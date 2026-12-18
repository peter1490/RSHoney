//! HASSH against the published salesforce/hassh README example.

use rsh_fingerprint::ssh::{
    self, KexInit, SshLimits, build_kexinit_payload, build_packet, parse_stream_start,
};

const CYBERDUCK_KEX: &[u8] = b"curve25519-sha256@libssh.org,diffie-hellman-group-exchange-sha256,ecdh-sha2-nistp521,ecdh-sha2-nistp384,ecdh-sha2-nistp256,diffie-hellman-group-exchange-sha1,diffie-hellman-group1-sha1,diffie-hellman-group14-sha1,diffie-hellman-group14-sha256,diffie-hellman-group15-sha512,diffie-hellman-group16-sha512,diffie-hellman-group17-sha512,diffie-hellman-group18-sha512,diffie-hellman-group14-sha256@ssh.com,diffie-hellman-group15-sha256,diffie-hellman-group15-sha256@ssh.com,diffie-hellman-group15-sha384@ssh.com,diffie-hellman-group16-sha256,diffie-hellman-group16-sha384@ssh.com,diffie-hellman-group16-sha512@ssh.com,diffie-hellman-group18-sha512@ssh.com";
const CYBERDUCK_ENC: &[u8] = b"aes128-cbc,aes128-ctr,aes192-cbc,aes192-ctr,aes256-cbc,aes256-ctr,blowfish-cbc,blowfish-ctr,cast128-cbc,cast128-ctr,idea-cbc,idea-ctr,serpent128-cbc,serpent128-ctr,serpent192-cbc,serpent192-ctr,serpent256-cbc,serpent256-ctr,3des-cbc,3des-ctr,twofish128-cbc,twofish128-ctr,twofish192-cbc,twofish192-ctr,twofish256-cbc,twofish256-ctr,twofish-cbc,arcfour,arcfour128,arcfour256";
const CYBERDUCK_MAC: &[u8] =
    b"hmac-sha1,hmac-sha1-96,hmac-md5,hmac-md5-96,hmac-sha2-256,hmac-sha2-512";
const CYBERDUCK_COMP: &[u8] = b"zlib@openssh.com,zlib,none";

const OPENSSH53_KEX: &[u8] = b"diffie-hellman-group-exchange-sha256,diffie-hellman-group-exchange-sha1,diffie-hellman-group14-sha1,diffie-hellman-group1-sha1";
const OPENSSH53_ENC: &[u8] = b"aes128-ctr,aes192-ctr,aes256-ctr,arcfour256,arcfour128,aes128-cbc,3des-cbc,blowfish-cbc,cast128-cbc,aes192-cbc,aes256-cbc,arcfour,rijndael-cbc@lysator.liu.se";
const OPENSSH53_MAC: &[u8] = b"hmac-md5,hmac-sha1,umac-64@openssh.com,hmac-ripemd160,hmac-ripemd160@openssh.com,hmac-sha1-96,hmac-md5-96";
const OPENSSH53_COMP: &[u8] = b"none,zlib@openssh.com";

fn cyberduck_payload() -> Vec<u8> {
    build_kexinit_payload(
        &[0x5a; 16],
        &[
            CYBERDUCK_KEX,
            b"ssh-rsa,ssh-dss",
            CYBERDUCK_ENC,
            CYBERDUCK_ENC,
            CYBERDUCK_MAC,
            CYBERDUCK_MAC,
            CYBERDUCK_COMP,
            CYBERDUCK_COMP,
            b"",
            b"",
        ],
        false,
    )
}

/// README "Example 1": the Cyberduck 6.7.1 hassh, `8a8ae540028bf433cd68356c1b9e8d5b`.
#[test]
fn hassh_cyberduck_published_vector() {
    let k = KexInit::parse_payload(&cyberduck_payload()).expect("parse");
    assert!(!k.truncated);
    let h = k.hassh();
    assert_eq!(h.hash, "8a8ae540028bf433cd68356c1b9e8d5b");
    assert!(h.algorithms.ends_with(";zlib@openssh.com,zlib,none"));
}

#[test]
fn hassh_from_packet_and_stream() {
    let packet = build_packet(&cyberduck_payload());
    let k = KexInit::parse(&packet).expect("parse packet");
    assert_eq!(k.hassh().hash, "8a8ae540028bf433cd68356c1b9e8d5b");

    let mut stream = b"SSH-2.0-Cyberduck/6.7.1.28683 (Mac OS X/10.13.6) (x86_64)\r\n".to_vec();
    stream.extend_from_slice(&packet);
    let s = parse_stream_start(&stream, &SshLimits::default()).expect("parse stream");
    assert_eq!(
        s.identification,
        "SSH-2.0-Cyberduck/6.7.1.28683 (Mac OS X/10.13.6) (x86_64)"
    );
    let k = s.kexinit.expect("kexinit");
    let fp = ssh::hassh_fingerprint(&k, Some(&s.identification));
    assert_eq!(fp.value, "8a8ae540028bf433cd68356c1b9e8d5b");
}

/// README "Example 2" lists the OpenSSH 5.3 server algorithms but no hash for them; the
/// expected MD5 was computed by hand from the documented hasshServerAlgorithms string.
#[test]
fn hassh_server_openssh53_hand_derived() {
    let payload = build_kexinit_payload(
        &[1; 16],
        &[
            OPENSSH53_KEX,
            b"ssh-rsa,ssh-dss",
            OPENSSH53_ENC,
            OPENSSH53_ENC,
            OPENSSH53_MAC,
            OPENSSH53_MAC,
            OPENSSH53_COMP,
            OPENSSH53_COMP,
            b"",
            b"",
        ],
        false,
    );
    let mut stream = b"banner line\r\nSSH-2.0-OpenSSH_5.3\r\n".to_vec();
    stream.extend_from_slice(&build_packet(&payload));
    let s = parse_stream_start(&stream, &SshLimits::default()).expect("parse");
    assert_eq!(s.preamble, vec!["banner line".to_owned()]);
    let k = s.kexinit.expect("kexinit");
    assert_eq!(k.hassh_server().hash, "b1c6c0d56317555b85c7005a3de29325");
}

#[test]
fn truncated_kexinit_is_flagged() {
    let payload = cyberduck_payload();
    let cut = payload.get(..300).expect("slice");
    let k = KexInit::parse_payload(cut).expect("parse");
    assert!(k.truncated);
    assert!(KexInit::parse_payload(&[20, 1, 2]).is_err());
    assert!(KexInit::parse_payload(&[21; 40]).is_err());
}
