#!/usr/bin/perl
# Instrument every PHP file that opens a MySQL connection so that each request
# tags its own session with the gateway's X-GT-Request-ID header.
#
# The gateway generates a request id, forwards it as X-GT-Request-ID, and this
# line runs `SET @gt_req='<id>'` on the same connection the lesson then uses.
# The general log groups statements by that marker.
use strict;
use warnings;
use File::Find;

my $root = $ARGV[0] || '/var/www/html';
my @files;
find(
    sub {
        push @files, $File::Find::name if /\.php$/ && -f $_;
    },
    $root
);

for my $file (@files) {
    open(my $in, '<', $file) or next;
    local $/;
    my $src = <$in>;
    close($in);

    my $changed = 0;
    $src =~ s{
        (\$(\w+)\s*=\s*\@?mysqli_connect\s*\([^;]*\);)
    }{
        my ($stmt, $var) = ($1, $2);
        my $marker =
            "\nif(isset(\$_SERVER['HTTP_X_GT_REQUEST_ID'])){" .
            "\@mysqli_query(\$$var,\"SET \@gt_req='\"." .
            "mysqli_real_escape_string(\$$var,\$_SERVER['HTTP_X_GT_REQUEST_ID']).\"'\");}";
        $changed = 1;
        $stmt . $marker;
    }gxe;

    next unless $changed;
    open(my $out, '>', $file) or die "write $file: $!";
    print $out $src;
    close($out);
    print "patched $file\n";
}
