#![forbid(unsafe_code)]

use zstd_core::common::cpu::{scalar_dispatch_mask, CpuId};

type FeatureQuery = (&'static str, u32, fn(CpuId) -> bool);

macro_rules! queries {
    ($($bit:literal => $feature:ident),+ $(,)?) => {
        &[$((stringify!($feature), $bit, CpuId::$feature)),+]
    };
}

// Register order and bit positions come from the upstream cpu.h contract.
const QUERIES: [&[FeatureQuery]; 4] = [
    queries![
        0 => sse3, 1 => pclmuldq, 2 => dtes64, 3 => monitor, 4 => dscpl,
        5 => vmx, 6 => smx, 7 => eist, 8 => tm2, 9 => ssse3, 10 => cnxtid,
        12 => fma, 13 => cx16, 14 => xtpr, 15 => pdcm, 17 => pcid, 18 => dca,
        19 => sse41, 20 => sse42, 21 => x2apic, 22 => movbe, 23 => popcnt,
        24 => tscdeadline, 25 => aes, 26 => xsave, 27 => osxsave, 28 => avx,
        29 => f16c, 30 => rdrand,
    ],
    queries![
        0 => fpu, 1 => vme, 2 => de, 3 => pse, 4 => tsc, 5 => msr, 6 => pae,
        7 => mce, 8 => cx8, 9 => apic, 11 => sep, 12 => mtrr, 13 => pge,
        14 => mca, 15 => cmov, 16 => pat, 17 => pse36, 18 => psn, 19 => clfsh,
        21 => ds, 22 => acpi, 23 => mmx, 24 => fxsr, 25 => sse, 26 => sse2,
        27 => ss, 28 => htt, 29 => tm, 31 => pbe,
    ],
    queries![
        3 => bmi1, 4 => hle, 5 => avx2, 7 => smep, 8 => bmi2, 9 => erms,
        10 => invpcid, 11 => rtm, 14 => mpx, 16 => avx512f, 17 => avx512dq,
        18 => rdseed, 19 => adx, 20 => smap, 21 => avx512ifma, 22 => pcommit,
        23 => clflushopt, 24 => clwb, 26 => avx512pf, 27 => avx512er,
        28 => avx512cd, 29 => sha, 30 => avx512bw, 31 => avx512vl,
    ],
    queries![0 => prefetchwt1, 1 => avx512vbmi],
];

#[test]
fn scalar_dispatch_disables_all_cpu_features() {
    let mask = scalar_dispatch_mask();
    assert_eq!([mask.f1c, mask.f1d, mask.f7b, mask.f7c], [0; 4]);
    for &(name, _, query) in QUERIES.into_iter().flatten() {
        assert!(!query(mask), "{name} must be disabled for scalar dispatch");
    }
}

#[test]
fn each_feature_depends_only_on_its_upstream_register_bit() {
    for changed_register in 0..QUERIES.len() {
        for changed_bit in 0..u32::BITS {
            for background in [0, u32::MAX] {
                let mut registers = [background; 4];
                registers[changed_register] ^= 1 << changed_bit;
                let [f1c, f1d, f7b, f7c] = registers;
                let id = CpuId { f1c, f1d, f7b, f7c };

                for (register, queries) in QUERIES.iter().enumerate() {
                    for &(name, bit, query) in *queries {
                        let is_changed = register == changed_register && bit == changed_bit;
                        assert_eq!(
                            query(id),
                            (background != 0) ^ is_changed,
                            "feature {name} with CPUID registers {registers:08x?}"
                        );
                    }
                }
            }
        }
    }
}
