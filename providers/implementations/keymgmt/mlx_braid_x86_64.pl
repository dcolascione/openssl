#! /usr/bin/env perl
# Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
# Licensed under the Apache License 2.0, available in LICENSE.

use strict;
use warnings;
use FindBin qw($Bin);

# The C driver checks these byte offsets against its context definitions.
sub vecmem {
    my ($base, $limb) = @_;
    return ($base + 32 * $limb) . '(%rsi)';
}

sub madd {
    my ($half, $a, $b, $dest) = @_;
    return "{vex} vpmadd52${half}uq $a,$b,%ymm$dest";
}

sub vector_square {
    my ($step, $split, $mr) = @_;
    # MR operates directly in MODEXP. The benchmark asserts these offsets.
    my ($x, $n, $n0, $t) = $mr ? (1280, 0, 16000, 14720) : (0, 640, 1280, 1344);
    my @ins = ('movq ' . (8 * $step) . '(%rbx),%rsi');
    my $load = sub { push @ins, 'vmovdqa ' . vecmem($_[0], $_[1]) . ",%ymm$_[2]" };
    my $store = sub { push @ins, "vmovdqa %ymm$_[2]," . vecmem($_[0], $_[1]) };
    my $zero = sub { push @ins, "vpxor %ymm$_[0],%ymm$_[0],%ymm$_[0]" };

    # Each tile accumulates eight consecutive radix-52 columns. Both halves
    # of a product use the original digit, including at tile boundaries.
    for (my $first = 0; $first < 40; $first += 8) {
        $zero->($_) for 0 .. 7;
        for (my $row = 0; $row < 20; $row += 4) {
            my @rows = grep { my $i = $_;
                grep { $i + $_ + 1 >= $first && $i + $_ < $first + 8 } $i + 1 .. 19
            } $row .. $row + 3;
            next unless @rows;
            $load->($x, $_, 8 + $_ - $row) for @rows;
            for my $j ($row + 1 .. 19) {
                my @active = grep {
                    $_ < $j && $_ + $j + 1 >= $first && $_ + $j < $first + 8
                } @rows;
                next unless @active;
                $load->($x, $j, 12);
                for my $i (@active) {
                    my $k = $i + $j - $first;
                    my $a = '%ymm' . (8 + $i - $row);
                    push @ins, madd('l', '%ymm12', $a, $k) if $k >= 0;
                    push @ins, madd('h', '%ymm12', $a, $k + 1) if $k < 7;
                }
            }
        }
        push @ins, "vpaddq %ymm$_,%ymm$_,%ymm$_" for 0 .. 7;
        for my $k (0, 2, 4, 6) {
            $load->($x, ($first + $k) / 2, 8);
            push @ins, madd('l', '%ymm8', '%ymm8', $k),
                       madd('h', '%ymm8', '%ymm8', $k + 1);
        }
        $store->($t, $first + $_, $_) for 0 .. 7;
    }

    $load->($n0, 0, 15);
    push @ins, 'vpcmpeqd %ymm14,%ymm14,%ymm14', 'vpsrlq $12,%ymm14,%ymm14';
    for (my $row = 0; $row < 20; $row += 4) {
        $load->($t, $row + $_, $_) for 0 .. 7;
        for my $i (0 .. 3) {
            my $q = 8 + $i;
            $zero->($q);
            push @ins, madd('l', '%ymm15', "%ymm$i", $q),
                       "vpaddq %ymm14,%ymm$i,%ymm13",
                       'vpsrlq $52,%ymm13,%ymm13';
            my $next = $i + 1;
            if ($split) {
                push @ins, madd('h', vecmem($n, 0), "%ymm$q", 13),
                           madd('l', vecmem($n, 1), "%ymm$q", $next),
                           "vpaddq %ymm13,%ymm$next,%ymm$next",
                           madd('h', vecmem($n, 1), "%ymm$q", $i + 2);
            } else {
                push @ins, "vpaddq %ymm13,%ymm$next,%ymm$next",
                           madd('h', vecmem($n, 0), "%ymm$q", $next);
            }
            for my $j (($split ? 2 : 1) .. 3) {
                push @ins, madd('l', vecmem($n, $j), "%ymm$q", $i + $j),
                           madd('h', vecmem($n, $j), "%ymm$q", $i + $j + 1);
            }
        }
        $store->($t, $row + $_, $_) for 4 .. 7;
        # Four reduction rows share each loaded modulus digit in the tile.
        for (my $first = 4; $first < 24; $first += 8) {
            my $len = $first == 20 ? 4 : 8;
            $load->($t, $row + $first + $_, $_) for 0 .. $len - 1;
            for my $j (4 .. 19) {
                next if $j + 4 < $first || $j >= $first + $len;
                $load->($n, $j, 12);
                for my $i (0 .. 3) {
                    my $k = $i + $j - $first;
                    my $q = '%ymm' . (8 + $i);
                    push @ins, madd('l', '%ymm12', $q, $k)
                        if $k >= 0 && $k < $len;
                    push @ins, madd('h', '%ymm12', $q, $k + 1)
                        if $k >= -1 && $k + 1 < $len;
                }
            }
            $store->($t, $row + $first + $_, $_) for 0 .. $len - 1;
        }
    }
    push @ins, 'vmovdqu ' . (96 + 32 * $step) . '(%rbx),%ymm9' unless $mr;
    $zero->(10);
    for my $i (0 .. 19) {
        $load->($t, 20 + $i, 0);
        push @ins, 'vpand %ymm9,%ymm0,%ymm1', 'vpaddq %ymm1,%ymm0,%ymm0' unless $mr;
        push @ins, 'vpaddq %ymm10,%ymm0,%ymm0', 'vpsrlq $52,%ymm0,%ymm10',
                   'vpand %ymm14,%ymm0,%ymm0';
        $store->($x, $i, 0);
    }
    return @ins;
}

# A tile of eight output words stays in registers across successive rows.
# Each row's carry across the tile boundary fits in one 64-bit word because
# (2^64 - 1)^2 + 2*(2^64 - 1) = 2^128 - 1.
my @tile = qw(%rax %rcx %rbp %r11 %r12 %r13 %r14 %r15);

sub scalar_tiles {
    my ($red, $x, $n, $t, $fused) = @_;
    my @ins;
    my $saved = sub { (528 + 8 * $_[0]) . '(%rdi)' };
    push @ins, 'movq $0,' . $t->(32) if $red;
    for (my $first = 0; $first < 32; $first += 8) {
        my $last = $first + 7;
        for my $u (0 .. 7) {
            push @ins, $red ? 'movq ' . $t->($first + $u) . ",$tile[$u]"
                            : "xorq $tile[$u],$tile[$u]";
        }
        for my $i (0 .. ($red ? 15 : 14)) {
            my $begin = $red ? $i : 2 * $i + 1;
            my $top = $i + 16;
            next if $begin > $last || $top < $first;
            my $lo = $begin > $first ? $begin : $first;
            my $hi = $top - 1 < $last ? $top - 1 : $last;
            if ($lo <= $hi) {
                if ($red && $lo == $i) {
                    push @ins, 'movq ' . $tile[$lo - $first] . ',%rdx',
                               'imulq 256(%rdi),%rdx', 'movq %rdx,' . $t->($i);
                } else {
                    push @ins, 'movq ' . ($red ? $t->($i) : $x->($i)) . ',%rdx';
                }
            }
            my ($prev, $high) = ('%r8', '%r10');
            push @ins, 'xorl %r9d,%r9d';
            push @ins, $lo > $begin ? 'movq ' . $saved->($i) . ",$prev"
                                    : "movq %r9,$prev";
            for my $k ($lo .. $hi) {
                my $dest = $tile[$k - $first];
                my $operand = $red ? $n->($k - $i) : $x->($k - $i);
                push @ins, "mulxq $operand,%r9,$high", "adcxq %r9,$dest",
                           "adoxq $prev,$dest";
                ($prev, $high) = ($high, $prev);
            }
            push @ins, 'movl $0,%r9d';
            if ($red && $top <= $last) {
                my $dest = $tile[$top - $first];
                push @ins, "adcxq $dest,$prev", 'adoxq ' . $t->(32) . ",$prev",
                           "movq $prev,$dest", "movq %r9,$high",
                           "adcxq %r9,$high", "adoxq %r9,$high", "movq $high," . $t->(32);
            } else {
                push @ins, "adcxq %r9,$prev", "adoxq %r9,$prev",
                           "movq $prev," . ($top > $last ? $saved->($i) : $tile[$top - $first]);
            }
        }
        if (!$red && $fused) {
            # Both outgoing flags have the same weight at a tile boundary.
            # Add their sum to the next tile's first diagonal: x[i]^2 + 2
            # fits in 128 bits, even when x[i] is 2^64 - 1.
            for my $k (0, 2, 4, 6) {
                push @ins, 'movq ' . $x->(($first + $k) / 2) . ',%rdx',
                           'mulxq %rdx,%r8,%r10';
                if (!$k) {
                    push @ins, 'addq ' . $t->(32) . ',%r8', 'adcq $0,%r10' if $first;
                    push @ins, 'xorl %r9d,%r9d';
                }
                push @ins, "adcxq $tile[$k],$tile[$k]", "adoxq %r8,$tile[$k]",
                           "adcxq $tile[$k+1],$tile[$k+1]", "adoxq %r10,$tile[$k+1]";
            }
            if ($last < 31) {
                push @ins, 'movl $0,%r8d', 'adcxq %r9,%r8', 'adoxq %r9,%r8',
                           'movq %r8,' . $t->(32);
            }
        }
        if (!$red || $first >= 16) {
            push @ins, "movq $tile[$_]," . $t->($first + $_) for 0 .. 7;
        }
    }
    return @ins;
}

sub scalar_square {
    my ($step, $blocked, $tail, $fused, $square_only) = @_;
    my $x = sub { (8 * $_[0]) . '(%rdi)' };
    my $n = sub { (128 + 8 * $_[0]) . '(%rdi)' };
    my $t = sub { (264 + 8 * $_[0]) . '(%rdi)' };
    my @ins = ('movq ' . (16 + 8 * $step) . '(%rbx),%rdi');
    push @ins, 'movq ' . (56 + 8 * $step) . '(%rbx),%r15' unless $tail || $blocked || $square_only;
    push @ins, 'xorl %r11d,%r11d', 'movq %r11,' . $t->(0),
               'movq %r11,' . $t->(31) unless $blocked;

    # CF adds the old accumulator and OF adds the previous high product.
    # Each triangular row extends the written part of t by one word. REDC
    # also has an existing top word and the pending carry from the prior row.
    my $row = sub {
        my ($i, $first, $src, $reduction) = @_;
        my ($prev, $hi) = ('%r8', '%r10');
        push @ins, 'xorl %r11d,%r11d', 'movq %r11,%r8';
        for my $j ($first .. 15) {
            my $word = $t->($i + $j);
            push @ins, 'mulxq ' . $src->($j) . ",%r9,$hi";
            push @ins, "adcxq $word,%r9" if $reduction || $i > 0;
            push @ins, "adoxq $prev,%r9";
            push @ins, "movq %r9,$word" unless $reduction && $j == 0;
            ($prev, $hi) = ($hi, $prev);
        }
        my $top = $t->($i + 16);
        if ($reduction) {
            push @ins, "adcxq $top,$prev", "adoxq %r13,$prev", "movq $prev,$top",
                       'movq %r11,%r13', 'adcxq %r11,%r13', 'adoxq %r11,%r13';
        } else {
            push @ins, "adcxq %r11,$prev", "adoxq %r11,$prev", "movq $prev,$top";
        }
    };
    if ($blocked) {
        push @ins, scalar_tiles(0, $x, $n, $t, $fused);
    } else {
        for my $i (0 .. 14) {
            push @ins, 'movq ' . $x->($i) . ',%rdx';
            $row->($i, $i + 1, $x, 0);
        }
    }

    unless ($fused) {
        # The two flag chains double the off-diagonal sum and inject the
        # diagonals, independently carrying into the next word.
        push @ins, 'xorl %r11d,%r11d';
        for my $i (0 .. 15) {
            push @ins, 'movq ' . $x->($i) . ',%rdx', 'mulxq %rdx,%r8,%r10';
            for my $half (0, 1) {
                my $word = $t->(2 * $i + $half);
                my $diag = $half ? '%r10' : '%r8';
                push @ins, "movq $word,%r9", 'adcxq %r9,%r9',
                           "adoxq $diag,%r9", "movq %r9,$word";
            }
        }
    }

    # x^2 < 2^2048. The last row's pending carry forms word 16 of REDC.
    if ($blocked) {
        push @ins, scalar_tiles(1, $x, $n, $t), 'movq ' . $t->(32) . ',%r13';
    } else {
        push @ins, 'movq %r11,%r13';
        for my $i (0 .. 15) {
            push @ins, 'movq ' . $t->($i) . ',%rdx', 'imulq 256(%rdi),%rdx';
            $row->($i, 0, $n, 1);
        }
    }
    if ($tail) {
        my $reduce8 = sub {
            my ($src) = @_;
            # The low eight differences stay in registers through the borrow test.
            push @ins, 'clc';
            for my $i (0 .. 15) {
                my $d = $i < 8 ? $tile[$i] : '%r8';
                push @ins, 'movq ' . $src->($i) . ",$d", 'sbbq ' . $n->($i) . ",$d";
                push @ins, "movq $d," . $x->($i) if $i >= 8;
            }
            push @ins, 'sbbq $0,%r9';
            for my $i (0 .. 15) {
                my $d = $i < 8 ? $tile[$i] : '%r8';
                push @ins, 'movq ' . $x->($i) . ",$d" if $i >= 8;
                push @ins, 'cmovcq ' . $src->($i) . ",$d", "movq $d," . $x->($i);
            }
        };
        push @ins, 'movq %r13,%r9';
        $reduce8->(sub { $t->($_[0] + 16) });
        return @ins if $square_only;
        # Comparing the exponent mask to zero sets ZF and clears CF.
        # CMOVNZ reads ZF while ADCX carries the optional doubling in CF.
        push @ins, 'xorl %r10d,%r10d', 'cmpq $0,' . (56 + 8 * $step) . '(%rbx)';
        for my $i (0 .. 15) {
            push @ins, 'movq ' . $x->($i) . ',%r8', 'movq %r10,%r9',
                       'cmovnzq %r8,%r9', 'adcxq %r9,%r8', 'movq %r8,' . $t->($i);
        }
        push @ins, 'movq %r10,%r9', 'adcxq %r10,%r9';
        $reduce8->($t);
        return @ins;
    }
    if ($blocked) {
        push @ins, 'xorl %r11d,%r11d', 'movq ' . (56 + 8 * $step) . '(%rbx),%r15';
    }
    my $reduce = sub {
        my ($src, $dst) = @_;
        push @ins, 'clc';
        for my $i (0 .. 15) {
            push @ins, 'movq ' . $src->($i) . ',%r8',
                       'sbbq ' . $n->($i) . ',%r8', 'movq %r8,' . $dst->($i);
        }
        push @ins, 'sbbq $0,%r13';
        for my $i (0 .. 15) {
            push @ins, 'movq ' . $dst->($i) . ',%r8',
                       'cmovcq ' . $src->($i) . ',%r8', 'movq %r8,' . $dst->($i);
        }
    };
    my $upper = sub { $t->($_[0] + 16) };
    $reduce->($upper, $x);
    return @ins if $square_only;

    # R is exactly 2^1024 here. Keep x canonical between scalar steps.
    for my $i (0 .. 15) {
        push @ins, 'movq ' . $x->($i) . ',%r8', 'andq %r15,%r8',
                   'movq %r8,' . $t->($i);
    }
    push @ins, 'clc';
    for my $i (0 .. 15) {
        push @ins, 'movq ' . $x->($i) . ',%r8', 'adcq ' . $t->($i) . ',%r8',
                   'movq %r8,' . $t->($i);
    }
    push @ins, 'movq %r11,%r13', 'adcq $0,%r13';
    $reduce->($t, $x);
    return @ins;
}

# Spread one ordered stream through the other. Only moves from the vector
# stream touch GPRs and its sole pointer, %rsi, is private to that stream.
sub schedule {
    my ($nv, $ns, $variant, $mr) = @_;
    $variant //= 'base';
    my $fused = $variant eq 'fused';
    my $full = $variant eq 'fast' || $fused;
    my $split = $variant eq 'dep' || $full;
    my $blocked = $variant eq 'rows' || $full;
    my $tail = $variant eq 'tail' || $full;
    my @v = map { vector_square($_, $split, $mr) } 0 .. $nv - 1;
    my $square_only = ($mr // '') eq 'witness';
    my @s = map { scalar_square($_, $blocked, $tail, $fused, $square_only) } 0 .. $ns - 1;
    return @s unless @v;
    my @mixed;
    my $j = 0;
    for (my $i = 0; $i < @v; $i++) {
        push @mixed, $v[$i];
        my $target = int(($i + 1) * @s / @v);
        push @mixed, $s[$j++] while $j < $target;
    }
    return @mixed;
}

if (@ARGV && $ARGV[0] eq '--mca') {
    die "usage: $0 --mca vector_steps scalar_steps [base|dep|tail|rows|fast|fused]\n"
        unless (@ARGV == 3 || @ARGV == 4) && $ARGV[1] =~ /^[012]$/
            && $ARGV[2] =~ /^[012345]$/ && ($ARGV[3] // 'base') =~ /^(base|dep|tail|rows|fast|fused)$/;
    print "$_\n" for schedule(@ARGV[1 .. $#ARGV]);
    exit;
}
# Production uses the measured Euler braid and the MR schedules for each core.
# The optional benchmark adds wider pacing and arithmetic ablations.
my $bench = grep { $_ eq '--bench' } @ARGV;
@ARGV = grep { $_ ne '--bench' } @ARGV;
my $flavour = shift @ARGV;
my $output = pop @ARGV;
die "usage: $0 elf [compiler flags] output.s\n"
    unless defined $flavour && $flavour eq 'elf' && defined $output;
open my $asm, '|-', $^X, "$Bin/../../../crypto/perlasm/x86_64-xlate.pl", $flavour, $output
    or die "cannot start perlasm: $!";
print {$asm} ".text\n";
my @paces = ([1,0], [0,1], [2,1], [1,1], [2,3], [1,2], [2,5]);
my @tests = ((map { ['base', @$_] } @paces),
             (map { [$_, 1, 1] } qw(dep tail rows)),
             (map { ['fast', @$_] } @paces),
             (map { ['fused', @$_] } ([0,1], [1,1], [2,3])),
             (map { ['rows', @$_] } ([0,1], [2,1], [1,2])));
@tests = (['base', 1, 1], ['fast', 1, 1]) unless $bench;
for my $variant (qw(base fast)) {
    push @tests, [$variant, 1, 0, 'solo'], [$variant, 1, 1, 'euler'];
    push @tests, [$variant, 1, 1, 'witness'] if $bench;
}
for my $test (@tests) {
    my ($variant, $nv, $ns, $mr) = @$test;
    my $prefix = $variant eq 'base' ? 'step' : "step_$variant";
    my $name = "${prefix}_${nv}_${ns}";
    $name = $variant eq 'base' ? 'ossl_mlx_braid_step_base'
                               : 'ossl_mlx_braid_step_tiled' unless $bench;
    $name = ($bench ? 'rsa_mr_' : 'ossl_mlx_mr_') . "${variant}_${mr}" if $mr;
    my @saved = $ns ? qw(rbx r13 r15) : qw(rbx);
    push @saved, qw(rbp r12 r14) if $ns && $variant =~ /^(rows|tail|fast|fused)$/;
    print {$asm} ".globl $name\n.hidden $name\n.type $name,\@function,1\n",
                 ".align 32\n$name:\n.cfi_startproc\n\tendbranch\n";
    print {$asm} "\tpushq %$_\n.cfi_push %$_\n" for @saved;
    print {$asm} "\tmovq %rdi,%rbx\n";
    print {$asm} "\t$_\n" for schedule($nv, $ns, $variant, $mr);
    print {$asm} "\tvzeroupper\n" if $nv;
    print {$asm} "\tpopq %$_\n.cfi_pop %$_\n" for reverse @saved;
    print {$asm} "\tret\n.cfi_endproc\n.size $name,.-$name\n";
}
close $asm or die "perlasm failed: $?";
