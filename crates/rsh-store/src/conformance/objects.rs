//! Conformance of [`ObjectStoreExt`] implementations.
//!
//! Every object written by the suite contains a random nonce from the environment, so the
//! suite can run repeatedly against the same bucket.

use bytes::Bytes;
use futures::StreamExt;
use rsh_base::Env;
use rsh_core::digest::Sha256Digest;

use super::{Outcome, ctx, ensure};
use crate::error::StoreError;
use crate::objects::{ByteStream, ObjectStoreExt, PutOptions};

/// What the backend under test supports.
#[derive(Clone, Copy, Debug)]
pub struct ObjectCaps {
    /// Legal holds can be set (S3: the bucket has object lock enabled).
    pub legal_hold: bool,
    /// Size of the large object written through `put_stream`; choose it above the backend's
    /// multipart threshold to exercise multipart uploads.
    pub large_object_bytes: usize,
}

impl Default for ObjectCaps {
    fn default() -> Self {
        Self {
            legal_hold: true,
            large_object_bytes: 3 << 20,
        }
    }
}

/// Runs every check.
pub async fn run(store: &dyn ObjectStoreExt, env: &dyn Env, caps: ObjectCaps) -> Outcome {
    let nonce: [u8; 16] = rsh_base::random_array(env);
    let tag = hex::encode(nonce);
    round_trip(store, &tag).await?;
    absent(store, &tag).await?;
    integrity_on_write(store, &tag).await?;
    streams(store, &tag, caps.large_object_bytes).await?;
    listing(store, &tag).await?;
    tags_and_holds(store, &tag, caps.legal_hold).await?;
    Ok(())
}

fn data(tag: &str, what: &str) -> Bytes {
    Bytes::from(format!("rsh-store conformance {tag} {what}"))
}

/// Deterministic pseudo-random bytes (xorshift), so large objects are not compressible.
fn noise(seed: u64, len: usize) -> Vec<u8> {
    let mut x = seed.wrapping_mul(2).wrapping_add(1);
    let mut out = Vec::with_capacity(len.saturating_add(8));
    while out.len() < len {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        out.extend_from_slice(&x.to_le_bytes());
    }
    out.truncate(len);
    out
}

/// Splits `data` into a stream of chunks of irregular sizes, empty chunks included.
fn chunked(data: &Bytes) -> ByteStream {
    let mut chunks = Vec::new();
    let mut rest = data.clone();
    let mut i = 0usize;
    while !rest.is_empty() {
        let n = [1usize, 0, 7_000, 65_536, 1 << 20, 333_333][i % 6].min(rest.len());
        chunks.push(Ok(rest.split_to(n)));
        i = i.wrapping_add(1);
    }
    futures::stream::iter(chunks).boxed()
}

async fn collect(s: ByteStream) -> Result<Vec<u8>, StoreError> {
    let mut out = Vec::new();
    let mut s = s;
    while let Some(c) = s.next().await {
        out.extend_from_slice(&c?);
    }
    Ok(out)
}

async fn round_trip(store: &dyn ObjectStoreExt, tag: &str) -> Outcome {
    let body = data(tag, "round trip");
    let stored = store.put(body.clone()).await.map_err(ctx("put"))?;
    ensure!(
        stored.sha256 == Sha256Digest::of(&body),
        "address is the SHA-256"
    );
    ensure!(
        stored.size == u64::try_from(body.len()).unwrap_or(0),
        "size reported"
    );
    ensure!(
        store.exists(&stored.sha256).await.map_err(ctx("exists"))?,
        "exists after put"
    );
    let back = store.get(&stored.sha256).await.map_err(ctx("get"))?;
    ensure!(back.as_ref() == Some(&body), "get returns the bytes");
    let again = store.put(body.clone()).await.map_err(ctx("put again"))?;
    ensure!(again == stored, "put is idempotent");
    let info = store.head(&stored.sha256).await.map_err(ctx("head"))?;
    ensure!(
        info.map(|i| (i.sha256, i.size)) == Some((stored.sha256, stored.size)),
        "head reports digest and size"
    );
    let empty = store.put(Bytes::new()).await.map_err(ctx("put empty"))?;
    ensure!(
        empty.sha256 == Sha256Digest::of(b"") && empty.size == 0,
        "empty object"
    );
    let back = store.get(&empty.sha256).await.map_err(ctx("get empty"))?;
    ensure!(
        back.is_some_and(|b| b.is_empty()),
        "empty object reads back"
    );
    Ok(())
}

async fn absent(store: &dyn ObjectStoreExt, tag: &str) -> Outcome {
    let missing = Sha256Digest::of(&data(tag, "never stored"));
    ensure!(
        store.get(&missing).await.map_err(ctx("get"))?.is_none(),
        "get of absent is None"
    );
    ensure!(
        !store.exists(&missing).await.map_err(ctx("exists"))?,
        "exists of absent"
    );
    ensure!(
        store.head(&missing).await.map_err(ctx("head"))?.is_none(),
        "head of absent"
    );
    ensure!(
        store
            .get_stream(&missing)
            .await
            .map_err(ctx("get_stream"))?
            .is_none(),
        "get_stream of absent"
    );
    ensure!(
        !store.delete(&missing).await.map_err(ctx("delete"))?,
        "delete of absent returns false"
    );
    let e = store.set_expirable(&missing, true).await;
    ensure!(
        matches!(e, Err(StoreError::NotFound { .. })),
        "set_expirable of absent: {e:?}"
    );
    let e = store.legal_hold(&missing).await;
    ensure!(
        matches!(e, Err(StoreError::NotFound { .. })),
        "legal_hold of absent: {e:?}"
    );
    Ok(())
}

async fn integrity_on_write(store: &dyn ObjectStoreExt, tag: &str) -> Outcome {
    let body = data(tag, "claimed");
    let wrong = Sha256Digest::of(&data(tag, "something else"));
    let r = store
        .put_with(
            body.clone(),
            PutOptions {
                expected: Some(wrong),
                ..PutOptions::default()
            },
        )
        .await;
    ensure!(
        matches!(r, Err(StoreError::Integrity(_))),
        "wrong expected digest: {r:?}"
    );
    let actual = Sha256Digest::of(&body);
    ensure!(
        !store.exists(&actual).await.map_err(ctx("exists"))?,
        "nothing stored after a failed claim"
    );
    let ok = store
        .put_with(
            body.clone(),
            PutOptions {
                expected: Some(actual),
                ..PutOptions::default()
            },
        )
        .await
        .map_err(ctx("put_with right digest"))?;
    ensure!(ok.sha256 == actual, "right expected digest accepted");
    Ok(())
}

async fn streams(store: &dyn ObjectStoreExt, tag: &str, large: usize) -> Outcome {
    let seed = u64::from_le_bytes(
        Sha256Digest::of(tag.as_bytes()).0[..8]
            .try_into()
            .unwrap_or([7; 8]),
    );
    // Unknown digest (staging + copy on S3).
    let big = Bytes::from(noise(seed, large));
    let digest = Sha256Digest::of(&big);
    let stored = store
        .put_stream(chunked(&big), PutOptions::default())
        .await
        .map_err(ctx("put_stream"))?;
    ensure!(stored.sha256 == digest, "streamed digest");
    ensure!(
        stored.size == u64::try_from(large).unwrap_or(0),
        "streamed size"
    );
    let s = store
        .get_stream(&digest)
        .await
        .map_err(ctx("get_stream"))?
        .ok_or_else(|| super::Failure("streamed object missing".into()))?;
    let back = collect(s).await.map_err(ctx("read stream"))?;
    ensure!(back == big, "streamed object reads back");
    // Re-streaming the same bytes is idempotent.
    let again = store
        .put_stream(chunked(&big), PutOptions::default())
        .await
        .map_err(ctx("put_stream again"))?;
    ensure!(again == stored, "put_stream idempotent");

    // Known digest (direct multipart on S3), right and wrong.
    let other = Bytes::from(noise(seed.wrapping_add(1), large));
    let other_digest = Sha256Digest::of(&other);
    ensure!(other_digest != digest, "test data differs");
    let r = store
        .put_stream(
            chunked(&other),
            PutOptions {
                expected: Some(digest),
                ..PutOptions::default()
            },
        )
        .await;
    ensure!(
        matches!(r, Err(StoreError::Integrity(_))),
        "stream with a wrong claim (object exists): {r:?}"
    );
    let r = store
        .put_stream(
            chunked(&other),
            PutOptions {
                expected: Some(Sha256Digest::of(b"not this")),
                ..PutOptions::default()
            },
        )
        .await;
    ensure!(
        matches!(r, Err(StoreError::Integrity(_))),
        "stream with a wrong claim: {r:?}"
    );
    ensure!(
        !store.exists(&other_digest).await.map_err(ctx("exists"))?,
        "nothing stored after a failed streamed claim"
    );
    let ok = store
        .put_stream(
            chunked(&other),
            PutOptions {
                expected: Some(other_digest),
                ..PutOptions::default()
            },
        )
        .await
        .map_err(ctx("put_stream with digest"))?;
    ensure!(ok.sha256 == other_digest, "stream with the right claim");
    let back = store.get(&other_digest).await.map_err(ctx("get"))?;
    ensure!(
        back.as_deref() == Some(&other[..]),
        "multipart object reads back"
    );

    // A small stream.
    let small = data(tag, "small stream");
    let s = store
        .put_stream(chunked(&small), PutOptions::default())
        .await
        .map_err(ctx("small put_stream"))?;
    ensure!(s.sha256 == Sha256Digest::of(&small), "small stream digest");

    for d in [digest, other_digest, s.sha256] {
        store.delete(&d).await.map_err(ctx("cleanup"))?;
    }
    Ok(())
}

async fn listing(store: &dyn ObjectStoreExt, tag: &str) -> Outcome {
    let mut digests = Vec::new();
    for i in 0..5 {
        let s = store
            .put(data(tag, &format!("listed {i}")))
            .await
            .map_err(ctx("put"))?;
        digests.push(s.sha256);
    }
    digests.sort();
    let mut all = Vec::new();
    let mut after = None;
    loop {
        let page = store.list(after, 2).await.map_err(ctx("list"))?;
        ensure!(page.len() <= 2, "page size respected");
        for w in page.windows(2) {
            ensure!(w[0].sha256 < w[1].sha256, "ascending order within a page");
        }
        if let (Some(prev), Some(first)) = (after, page.first()) {
            ensure!(prev < first.sha256, "pages strictly after the cursor");
        }
        let Some(last) = page.last() else { break };
        after = Some(last.sha256);
        all.extend(page.iter().map(|i| i.sha256));
    }
    for d in &digests {
        ensure!(all.contains(d), "every stored object is listed");
    }
    for w in all.windows(2) {
        ensure!(w[0] < w[1], "ascending order across pages, no duplicates");
    }
    for d in &digests {
        ensure!(
            store.delete(d).await.map_err(ctx("delete"))?,
            "delete returns true"
        );
        ensure!(
            !store.exists(d).await.map_err(ctx("exists"))?,
            "gone after delete"
        );
        ensure!(
            store.get(d).await.map_err(ctx("get"))?.is_none(),
            "get after delete"
        );
    }
    Ok(())
}

async fn tags_and_holds(store: &dyn ObjectStoreExt, tag: &str, legal_hold: bool) -> Outcome {
    let a = store
        .put_with(
            data(tag, "expirable"),
            PutOptions {
                expirable: true,
                ..PutOptions::default()
            },
        )
        .await
        .map_err(ctx("put expirable"))?;
    ensure!(
        store.expirable(&a.sha256).await.map_err(ctx("expirable"))?,
        "tag set on write"
    );
    store
        .set_expirable(&a.sha256, false)
        .await
        .map_err(ctx("clear tag"))?;
    ensure!(
        !store.expirable(&a.sha256).await.map_err(ctx("expirable"))?,
        "tag cleared"
    );
    store
        .set_expirable(&a.sha256, true)
        .await
        .map_err(ctx("set tag"))?;
    ensure!(
        store.expirable(&a.sha256).await.map_err(ctx("expirable"))?,
        "tag set again"
    );
    if legal_hold {
        ensure!(
            !store
                .legal_hold(&a.sha256)
                .await
                .map_err(ctx("legal_hold"))?,
            "no hold by default"
        );
        store
            .set_legal_hold(&a.sha256, true)
            .await
            .map_err(ctx("set hold"))?;
        ensure!(
            store
                .legal_hold(&a.sha256)
                .await
                .map_err(ctx("legal_hold"))?,
            "hold set"
        );
        let r = store.delete(&a.sha256).await;
        ensure!(
            matches!(r, Err(StoreError::Forbidden(_))),
            "delete under hold: {r:?}"
        );
        ensure!(
            store.exists(&a.sha256).await.map_err(ctx("exists"))?,
            "held object kept"
        );
        store
            .set_legal_hold(&a.sha256, false)
            .await
            .map_err(ctx("release hold"))?;
    }
    ensure!(
        store.delete(&a.sha256).await.map_err(ctx("delete"))?,
        "deleted"
    );
    Ok(())
}
