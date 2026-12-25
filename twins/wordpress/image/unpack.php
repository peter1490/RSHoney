<?php
// Build time only: unpacks a release archive and gives everything it holds the time of the
// archive's newest entry, which is when the release was made (WordPress.org packs a release
// from its tag). The times a site shows are derived from it at start (prepare.php).
declare(strict_types=1);

[, $archive, $into] = $argv;

$zip = new ZipArchive();
if ($zip->open($archive) !== true) {
    fwrite(STDERR, "unpack: cannot open $archive\n");
    exit(1);
}
$newest = 0;
$paths = [];
for ($i = 0; $i < $zip->numFiles; $i++) {
    $entry = $zip->statIndex($i);
    $newest = max($newest, $entry['mtime']);
    // The entry and the directories above it, which an archive need not list.
    for ($path = rtrim($entry['name'], '/'); $path !== '.' && $path !== ''; $path = dirname($path)) {
        $paths[$path] = true;
    }
}
if ($newest === 0 || !$zip->extractTo($into)) {
    fwrite(STDERR, "unpack: cannot extract $archive\n");
    exit(1);
}
foreach (array_keys($paths) as $path) {
    touch("$into/$path", $newest) || exit(1);
}
