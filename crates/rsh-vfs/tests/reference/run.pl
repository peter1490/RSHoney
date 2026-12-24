# Runs scenarios.txt below the directory given as the first argument, which must be the
# root of its own mount (ro_ scenarios remount it). Prints `name result,result,...`.
use strict;
use warnings;
no warnings 'io';
use POSIX ();
use Fcntl qw(O_RDONLY O_WRONLY O_RDWR O_CREAT O_EXCL O_TRUNC O_APPEND SEEK_SET);

my ($root, $list) = @ARGV;
die "usage: run.pl ROOT SCENARIOS\n" unless defined $list;

sub errno_name {
    for my $name (sort keys %!) {
        return $name if $!{$name} && $name ne 'EWOULDBLOCK' && $name ne 'ENOTSUP';
    }
    return "errno" . ($! + 0);
}
sub result { my ($ok) = @_; return $ok ? 'ok' : errno_name() }

open(my $in, '<', $list) or die "$list: $!\n";
while (my $line = <$in>) {
    next if $line =~ /^\s*(#|$)/;
    chomp $line;
    my ($name, $setup, $ops) = map { s/^\s+|\s+$//gr } split /\|/, $line, 3;
    my $dir = "$root/$name";
    mkdir $dir or die "$dir: $!\n";
    chdir $dir or die "$dir: $!\n";
    for my $op (split /\s*;\s*/, $setup) {
        my ($what, @a) = split /\s+/, $op;
        next unless defined $what;
        if ($what eq 'file') {
            open(my $f, '>', $a[0]) or die "$a[0]: $!\n";
            print {$f} $a[1];
            close $f;
        } elsif ($what eq 'dir') { mkdir $a[0] or die }
        elsif ($what eq 'sym') { symlink $a[0], $a[1] or die }
        elsif ($what eq 'hard') { link $a[0], $a[1] or die }
        else { die "setup $what\n" }
    }
    my $ro = $name =~ /^ro_/;
    if ($ro) { system('mount', '-o', 'remount,ro', $root) == 0 or die "remount\n" }
    my (%handle, %fd, %mark, @out);
    for my $op (split /\s*;\s*/, $ops) {
        my ($what, @a) = split /\s+/, $op;
        if ($what eq 'link') { push @out, result(link $a[0], $a[1]) }
        elsif ($what eq 'unlink') { push @out, result(unlink $a[0]) }
        elsif ($what eq 'rmdir') { push @out, result(rmdir $a[0]) }
        elsif ($what eq 'mkdir') { push @out, result(mkdir $a[0]) }
        elsif ($what eq 'rename') { push @out, result(rename $a[0], $a[1]) }
        elsif ($what eq 'symlink') { push @out, result(symlink $a[0], $a[1]) }
        elsif ($what eq 'truncate') { push @out, result(truncate $a[0], $a[1]) }
        elsif ($what eq 'open') {
            my ($h, $path, $flags) = @a;
            my $r = $flags =~ /r/;
            my $w = $flags =~ /[wa]/;
            my $mode = $r && $w ? O_RDWR : $w ? O_WRONLY : O_RDONLY;
            $mode |= O_APPEND if $flags =~ /a/;
            $mode |= O_CREAT if $flags =~ /c/;
            $mode |= O_EXCL if $flags =~ /x/;
            $mode |= O_TRUNC if $flags =~ /t/;
            if (sysopen(my $fh, $path, $mode)) {
                $handle{$h} = $fh;
                $fd{$h} = fileno($fh);
                push @out, 'ok';
            }
            else { push @out, errno_name() }
        }
        # Raw descriptors, so that a closed one reaches the kernel.
        elsif ($what eq 'read') {
            my $buf = '';
            my $n = POSIX::read($fd{$a[0]}, $buf, $a[1]);
            push @out, defined $n ? "ok:$buf" : errno_name();
        }
        elsif ($what eq 'write' || $what eq 'pwrite') {
            my $data = $a[-1];
            POSIX::lseek($fd{$a[0]}, $a[1], SEEK_SET) if $what eq 'pwrite';
            push @out, result(defined POSIX::write($fd{$a[0]}, $data, length $data));
        }
        elsif ($what eq 'ftrunc') { push @out, result(truncate $handle{$a[0]}, $a[1]) }
        elsif ($what eq 'close') { push @out, result(defined POSIX::close($fd{$a[0]})) }
        elsif ($what eq 'cat') {
            if (open(my $f, '<', $a[0])) {
                local $/;
                my $d = <$f>;
                push @out, "ok:" . ($d // '');
            } else { push @out, errno_name() }
        }
        elsif ($what eq 'nlink') { my @s = lstat $a[0]; push @out, @s ? $s[3] : errno_name() }
        elsif ($what eq 'fnlink') {
            my @s = POSIX::fstat($fd{$a[0]});
            push @out, @s ? $s[3] : errno_name();
        }
        elsif ($what eq 'size') { my @s = lstat $a[0]; push @out, @s ? $s[7] : errno_name() }
        elsif ($what eq 'same') {
            my @x = lstat $a[0];
            my @y = lstat $a[1];
            push @out, @x && @y && $x[1] == $y[1] ? 'yes' : 'no';
        }
        elsif ($what eq 'readlink') {
            my $t = readlink $a[0];
            push @out, defined $t ? "ok:$t" : errno_name();
        }
        elsif ($what eq 'ls') {
            if (opendir(my $d, $a[0])) {
                my @e = sort grep { $_ ne '.' && $_ ne '..' } readdir $d;
                closedir $d;
                push @out, "ok:" . join('+', @e);
            } else { push @out, errno_name() }
        }
        elsif ($what eq 'old') { push @out, result(utime 1000, 2000, $a[0]) }
        elsif ($what eq 'sleep') { select(undef, undef, undef, 0.05); push @out, 'ok' }
        elsif ($what eq 'mark' || $what eq 'moved') {
            # Times::HiRes is not in perl-base: coreutils prints the nanoseconds.
            my $t = `stat -c %x -- "$a[0]"`;
            chomp $t;
            if ($what eq 'mark') { $mark{$a[0]} = $t; push @out, 'ok' }
            else { push @out, $mark{$a[0]} eq $t ? 'same' : 'moved' }
        }
        else { die "operation $what\n" }
    }
    close $_ for grep { defined fileno($_) } values %handle;
    if ($ro) { system('mount', '-o', 'remount,rw', $root) == 0 or die "remount\n" }
    print "$name ", join(',', @out), "\n";
    chdir '/' or die;
}
