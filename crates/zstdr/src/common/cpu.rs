#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CpuId {
    pub f1c: u32,
    pub f1d: u32,
    pub f7b: u32,
    pub f7c: u32,
}

/// Returns the dispatch mask for the scalar-only build.
///
/// All bits are clear regardless of the host CPU. This is a dispatch policy,
/// not a snapshot of the host's CPUID registers.
pub fn scalar_dispatch_mask() -> CpuId {
    CpuId::default()
}

macro_rules! feature_queries {
    ($($register:ident { $($name:ident: $bit:literal),+ $(,)? })+) => {
        impl CpuId {
            $($(
                pub const fn $name(self) -> bool {
                    self.$register & (1_u32 << $bit) != 0
                }
            )+)+
        }
    };
}

feature_queries! {
    f1c {
        sse3: 0,
        pclmuldq: 1,
        dtes64: 2,
        monitor: 3,
        dscpl: 4,
        vmx: 5,
        smx: 6,
        eist: 7,
        tm2: 8,
        ssse3: 9,
        cnxtid: 10,
        fma: 12,
        cx16: 13,
        xtpr: 14,
        pdcm: 15,
        pcid: 17,
        dca: 18,
        sse41: 19,
        sse42: 20,
        x2apic: 21,
        movbe: 22,
        popcnt: 23,
        tscdeadline: 24,
        aes: 25,
        xsave: 26,
        osxsave: 27,
        avx: 28,
        f16c: 29,
        rdrand: 30,
    }
    f1d {
        fpu: 0,
        vme: 1,
        de: 2,
        pse: 3,
        tsc: 4,
        msr: 5,
        pae: 6,
        mce: 7,
        cx8: 8,
        apic: 9,
        sep: 11,
        mtrr: 12,
        pge: 13,
        mca: 14,
        cmov: 15,
        pat: 16,
        pse36: 17,
        psn: 18,
        clfsh: 19,
        ds: 21,
        acpi: 22,
        mmx: 23,
        fxsr: 24,
        sse: 25,
        sse2: 26,
        ss: 27,
        htt: 28,
        tm: 29,
        pbe: 31,
    }
    f7b {
        bmi1: 3,
        hle: 4,
        avx2: 5,
        smep: 7,
        bmi2: 8,
        erms: 9,
        invpcid: 10,
        rtm: 11,
        mpx: 14,
        avx512f: 16,
        avx512dq: 17,
        rdseed: 18,
        adx: 19,
        smap: 20,
        avx512ifma: 21,
        pcommit: 22,
        clflushopt: 23,
        clwb: 24,
        avx512pf: 26,
        avx512er: 27,
        avx512cd: 28,
        sha: 29,
        avx512bw: 30,
        avx512vl: 31,
    }
    f7c {
        prefetchwt1: 0,
        avx512vbmi: 1,
    }
}
