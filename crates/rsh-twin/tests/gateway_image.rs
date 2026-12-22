//! The helper image is built from fixed inputs. It holds the programs that contain a twin, so
//! what goes into it is not left to what a registry or a crate index serves on the day.

#[test]
fn the_helper_image_is_built_from_pinned_inputs() {
    let dockerfile = include_str!("../gateway/Dockerfile");
    let bases: Vec<&str> = dockerfile
        .lines()
        .filter_map(|l| l.strip_prefix("FROM "))
        .collect();
    let external: Vec<&&str> = bases.iter().filter(|b| b.contains(':')).collect();
    assert_eq!(external.len(), 1, "{bases:?}");
    assert!(external[0].contains("@sha256:"), "{external:?}");
    // Every package is held to a release.
    let packages: Vec<&str> = dockerfile
        .lines()
        .skip_while(|l| !l.starts_with("RUN apk add"))
        .take_while(|l| !l.contains("rm -rf"))
        .flat_map(str::split_whitespace)
        .filter(|w| !["RUN", "apk", "add", "--no-cache", "\\"].contains(w))
        .collect();
    assert!(packages.len() >= 5, "{packages:?}");
    for package in packages {
        assert!(package.contains('~'), "{package} is not held to a release");
    }
    let build = include_str!("../gateway/build.sh");
    assert!(build.contains("cargo build --locked "), "{build}");
}
