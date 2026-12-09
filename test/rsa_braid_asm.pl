#! /usr/bin/env perl
# Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
# Licensed under the Apache License 2.0, available in LICENSE.

use strict;
use warnings;
use FindBin qw($Bin);

my $generator = "$Bin/../providers/implementations/keymgmt/mlx_braid_x86_64.pl";
exec $^X, $generator, @ARGV, ($ARGV[0] eq '--mca' ? () : '--bench');
die "cannot start $generator: $!";