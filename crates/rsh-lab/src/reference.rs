//! What a lab reference actually runs, asked of Docker.
//!
//! A target definition declares an image and a version; a container can run something else
//! (rebuilt, repinned, or a stack started from another checkout). A capture of a lab stack
//! records what Docker says is answering, and refuses to go on when that is not what the
//! target declares. A build records an image only when it was confirmed this way.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::LabError;
use crate::isolation::Docker;
use crate::target::TargetDef;

/// The image a reference container runs, as Docker describes it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunningImage {
    /// The name the container was started from.
    pub name: String,
    /// Its content digest (`sha256:…`).
    pub id: String,
    /// The registry digests Docker knows it by (`name@sha256:…`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub repo_digests: Vec<String>,
    /// The product version the image states, when the target says where
    /// (`product.version_env`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

fn product<'a>(target: &'a TargetDef, key: &str) -> Option<&'a str> {
    target.product.as_ref()?.get(key)?.as_str()
}

/// The image the target declares: the first word (a local build is described after it).
pub fn declared_image(target: &TargetDef) -> Option<&str> {
    product(target, "image")?.split_whitespace().next()
}

/// Refuses a running image that is not the one the target declares.
pub fn confirm(target: &TargetDef, running: &RunningImage) -> Result<(), LabError> {
    let differs = |what: String| {
        Err(LabError::Invalid(format!(
            "reference {}: {what}; what was captured is not what the target declares",
            target.ref_id
        )))
    };
    let Some(declared) = declared_image(target) else {
        return differs("the target declares no image".into());
    };
    let pinned = declared.split_once('@').map(|(_, digest)| digest);
    let same = match pinned {
        Some(digest) => {
            running.id == digest
                || running
                    .repo_digests
                    .iter()
                    .any(|d| d.split_once('@').is_some_and(|(_, d)| d == digest))
        }
        // A local build has no registry digest: the name it was built as.
        None => running.name == declared,
    };
    if !same {
        return differs(format!(
            "the container runs {} ({}), the target declares {declared}",
            running.name, running.id
        ));
    }
    if product(target, "version_env").is_some() {
        let declared = product(target, "version").unwrap_or("");
        match running.version.as_deref() {
            Some(v) if v == declared => {}
            v => {
                return differs(format!(
                    "the image states version {}, the target declares {declared:?}",
                    v.map_or_else(|| "nothing".to_owned(), |v| format!("{v:?}"))
                ));
            }
        }
    }
    Ok(())
}

fn label<'a>(container: &'a Value, key: &str) -> &'a str {
    container
        .pointer("/Config/Labels")
        .and_then(|l| l.get(key))
        .and_then(Value::as_str)
        .unwrap_or("")
}

/// What answers `target` now: the compose service named by `deployment.service`, in the
/// project of whatever publishes the target's ports. `None` when no container publishes them
/// (the reference does not run under Docker).
pub fn look_up(docker: &dyn Docker, target: &TargetDef) -> Result<Option<RunningImage>, LabError> {
    let service = target
        .product
        .as_ref()
        .and_then(|p| p.pointer("/deployment/service"))
        .and_then(Value::as_str);
    let Some(service) = service else {
        return Ok(None);
    };
    let refused = |what: String| LabError::Invalid(format!("reference {}: {what}", target.ref_id));
    let mut projects = std::collections::BTreeSet::new();
    for def in target.services.values() {
        for publisher in docker.containers(&[format!("publish={}", def.port)])? {
            let c = docker.container(&publisher)?;
            let project = label(&c, "com.docker.compose.project");
            if !project.is_empty() {
                projects.insert(project.to_owned());
            }
        }
    }
    let mut projects = projects.into_iter();
    let Some(project) = projects.next() else {
        return Ok(None);
    };
    if let Some(other) = projects.next() {
        return Err(refused(format!(
            "its ports are published by two projects, {project} and {other}"
        )));
    }
    let found = docker.containers(&[
        format!("label=com.docker.compose.project={project}"),
        format!("label=com.docker.compose.service={service}"),
    ])?;
    let [name] = found.as_slice() else {
        return Err(refused(format!(
            "{project} has {} running containers for {service}",
            found.len()
        )));
    };
    let c = docker.container(name)?;
    let text = |p: &str| {
        c.pointer(p)
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned()
    };
    let (image, id) = (text("/Config/Image"), text("/Image"));
    if image.is_empty() || id.is_empty() {
        return Err(refused(format!("docker does not say what {name} runs")));
    }
    let about = docker.image(&id)?;
    let list = |p: &str| -> Vec<String> {
        about
            .pointer(p)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect()
    };
    let version = product(target, "version_env").and_then(|key| {
        list("/Config/Env")
            .iter()
            .find_map(|e| e.split_once('=').filter(|(k, _)| *k == key))
            .map(|(_, v)| v.to_owned())
    });
    Ok(Some(RunningImage {
        name: image,
        id,
        repo_digests: list("/RepoDigests"),
        version,
    }))
}
