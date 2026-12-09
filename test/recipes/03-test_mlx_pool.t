#! /usr/bin/env perl
# Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
#
# Licensed under the Apache License 2.0 (the "License"). You may not use
# this file except in compliance with the License. You can obtain a copy
# in the file LICENSE in the source distribution or at
# https://www.openssl.org/source/license.html

use strict;
use OpenSSL::Test;
use OpenSSL::Test::Simple;
use OpenSSL::Test::Utils;

setup("test_mlx_pool");

plan skip_all => "requires Linux, ML-KEM, static libraries, and threaded key generation"
    if $^O ne "linux" || disabled("ml-kem") || disabled("static")
        || disabled("threads") || disabled("thread-pool");

simple_test("test_mlx_pool", "mlx_pool_test");
