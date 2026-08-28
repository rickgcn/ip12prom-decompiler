//! Independently curated IP12 physical device-address catalog.

use crate::address::PhysicalAddress;

/// Reports whether a physical address belongs to an IP12 device or bus window.
#[must_use]
pub const fn is_ip12_mmio(address: PhysicalAddress) -> bool {
    matches!(address.value(), 0x1000_0000..=0x1fbf_ffff)
}

/// Returns a stable name for an exact IP12 hardware register address.
#[must_use]
pub fn symbol(address: PhysicalAddress) -> Option<&'static str> {
    HARDWARE_SYMBOLS
        .iter()
        .find(|entry| entry.0 == address.value())
        .map(|entry| entry.1)
}

/// Returns the named masks defined for an exact IP12 hardware register.
///
/// Multiple names may share a mask when the platform assigns mode-dependent
/// meanings to the same physical bit.
#[must_use]
pub fn bit_fields(address: PhysicalAddress) -> &'static [(&'static str, u32)] {
    match address.value() {
        0x1fa0_0000 => CPU_CONFIG_BITS,
        0x1fa0_0004 => SYS_MODE_BITS,
        0x1fa0_0008 => SYSID_BITS,
        0x1fa1_0200 => PARITY_ERROR_BITS,
        0x1fb8_0094 | 0x1fb0_0094 | 0x1f98_0094 => SCSI_CONTROL_BITS,
        0x1fb8_00b4 => PARALLEL_CONTROL_BITS,
        0x1fb8_00c3 => HPC_ENDIAN_BITS,
        0x1fb8_01c3 | 0x1fb8_01c7 => LIO_0_BITS,
        0x1fb8_01cb | 0x1fb8_01cf => LIO_1_BITS,
        0x1fb8_01df => PORT_CONFIG_BITS,
        0x1fb8_01bf => CPU_AUX_CONTROL_BITS,
        0x1fbd_0004 => VIP12_CONFIG_BITS,
        _ => &[],
    }
}

const CPU_CONFIG_BITS: &[(&str, u32)] = &[
    ("CONFIG_RFE", 0x0001),
    ("CONFIG_BIGEND", 0x0002),
    ("CONFIG_DBE", 0x0004),
    ("CONFIG_IBE", 0x0008),
    ("CONFIG_GDE", 0x0010),
    ("CONFIG_GSE", 0x0020),
    ("CONFIG_FREF", 0x0040),
    ("CONFIG_DVMEBE", 0x0080),
    ("CONFIG_OLDFREF", 0x0080),
    ("CONFIG_GR2", 0x0100),
    ("CONFIG_INIT", 0x0200),
    ("CONFIG_ENPAR", 0x0400),
    ("CONFIG_SLAVE", 0x0800),
    ("CONFIG_ARB", 0x1000),
    ("CONFIG_BADPAR", 0x2000),
    ("CONFIG_DOG", 0x4000),
    ("CONFIG_GRRESET", 0x8000),
];

const SYS_MODE_BITS: &[(&str, u32)] = &[
    ("MODE_DBSIZE", 0x03),
    ("MODE_IBSIZE", 0x0c),
    ("MODE_ISTRM", 0x10),
    ("MODE_NCSH", 0x20),
    ("MODE_STP", 0x40),
    ("MODE_BDRV", 0x80),
];

const SYSID_BITS: &[(&str, u32)] = &[
    ("SID_FPPRES", 0x01),
    ("SID_GDMAERR", 0x04),
    ("SID_GDMARDY", 0x08),
    ("SID_VMERMW", 0x20),
    ("SID_REV", 0x01c0),
];

const PARITY_ERROR_BITS: &[(&str, u32)] = &[
    ("PAR_GDMA", 0x01),
    ("PAR_DMA", 0x02),
    ("PAR_CPU", 0x04),
    ("PAR_VME", 0x08),
    ("PAR_B3", 0x10),
    ("PAR_B2", 0x20),
    ("PAR_B1", 0x40),
    ("PAR_B0", 0x80),
];

const SCSI_CONTROL_BITS: &[(&str, u32)] = &[
    ("SCSI_RESET", 0x01),
    ("SCSI_FLUSH", 0x02),
    ("SCSI_TO_MEM", 0x10),
    ("SCSI_STARTDMA", 0x80),
];

const PARALLEL_CONTROL_BITS: &[(&str, u32)] = &[
    ("PAR_CTRL_RESET", 0x01),
    ("PAR_CTRL_INT", 0x02),
    ("PAR_CTRL_CLRINT", 0x02),
    ("PAR_CTRL_POLARITY", 0x04),
    ("PAR_CTRL_SOFTACK", 0x08),
    ("PAR_CTRL_PPTOMEM", 0x10),
    ("PAR_CTRL_IGNACK", 0x20),
    ("PAR_CTRL_FLUSH", 0x40),
    ("PAR_CTRL_STRTDMA", 0x80),
];

const HPC_ENDIAN_BITS: &[(&str, u32)] = &[
    ("HPC_CPU_LITTLE", 0x01),
    ("HPC_ENET_LITTLE", 0x02),
    ("HPC_SCSI_LITTLE", 0x04),
    ("HPC_PAR_LITTLE", 0x08),
    ("HPC_DSP_LITTLE", 0x10),
    ("HPC_REV_MASK", 0xc0),
];

const LIO_0_BITS: &[(&str, u32)] = &[
    ("LIO_GIO_0", 0x01),
    ("LIO_CENTR", 0x02),
    ("LIO_SCSI", 0x04),
    ("LIO_ENET", 0x08),
    ("LIO_GDMA", 0x10),
    ("LIO_DUART", 0x20),
    ("LIO_GIO_1", 0x40),
    ("LIO_VME0", 0x80),
];

const LIO_1_BITS: &[(&str, u32)] = &[
    ("LIO_GR1MODE", 0x02),
    ("LIO_VME1", 0x08),
    ("LIO_DSP", 0x10),
    ("LIO_AC", 0x20),
    ("LIO_VIDEO", 0x40),
    ("LIO_GIO_2", 0x80),
];

const PORT_CONFIG_BITS: &[(&str, u32)] = &[
    ("PCON_PARITY", 0x01),
    ("PCON_SER0RTS", 0x02),
    ("PCON_SER1RTS", 0x04),
    ("PCON_CLEARVRI", 0x08),
    ("PCON_POWER", 0x10),
];

const CPU_AUX_CONTROL_BITS: &[(&str, u32)] = &[
    ("SER_TO_CPU", 0x10),
    ("CPU_TO_SER", 0x08),
    ("SERCLK", 0x04),
    ("CONSOLE_CS", 0x02),
    ("CONSOLE_LED", 0x01),
    ("NVRAM_PRE", 0x01),
];

const VIP12_CONFIG_BITS: &[(&str, u32)] = &[
    ("VIP12_A32_MASK", 0x000f),
    ("VIP12_LMEN", 0x0010),
    ("VIP12_PRI", 0x0020),
    ("VIP12_AM", 0x0040),
    ("VIP12_A24ALL", 0x0080),
    ("VIP12_A24CTL", 0x0300),
    ("VIP12_A24ADDR", 0x0c00),
    ("VIP12_A32ADDR", 0x7000),
    ("VIP12_LMTRIG", 0x8000),
];

const HARDWARE_SYMBOLS: &[(u32, &str)] = &[
    (0x1df0_0000, "VME_IACK"),
    (0x1fa0_0000, "CPU_CONFIG"),
    (0x1fa0_0004, "SYS_MODE"),
    (0x1fa0_0008, "SYSID"),
    (0x1fa1_0000, "MEM_CONF_ADDR0"),
    (0x1fa1_0004, "MEM_CONF_ADDR1"),
    (0x1fa1_0100, "WRITEONLY_REFRESH_TIMER"),
    (0x1fa1_0200, "PAR_ERR_ADDR"),
    (0x1fa1_0204, "CPU_PAR_ADDR"),
    (0x1fa1_0208, "DMA_PAR_ADDR"),
    (0x1fa1_0210, "PAR_CL_ADDR"),
    (0x1fa2_0000, "GIO_SLOT0_ADDR"),
    (0x1fa2_0004, "GIO_SLOT1_ADDR"),
    (0x1fa2_0008, "GIO_BURST_ADDR"),
    (0x1fa2_000c, "GIO_DELAY_ADDR"),
    (0x1fa7_0000, "TW_TRIG_ADDR"),
    (0x1fa8_0000, "TW_STATUS_ADDR"),
    (0x1fa8_0004, "TW_START_ADDR"),
    (0x1fa8_0008, "TW_MASK_ADDR"),
    (0x1fa8_000c, "TW_SUBS_ADDR"),
    (0x1fa9_0000, "VME_RMW_ADDR"),
    (0x1faa_0000, "GDMA_DABR_PHYS"),
    (0x1faa_0004, "GDMA_BUFADR_PHYS"),
    (0x1faa_0008, "GDMA_BUFLEN_PHYS"),
    (0x1faa_000c, "GDMA_DEST_PHYS"),
    (0x1faa_0010, "GDMA_STRIDE_PHYS"),
    (0x1faa_0014, "GDMA_NEXTDESC"),
    (0x1faa_0100, "GDMA_START_PHYS"),
    (0x1f90_0000, "HPC_3_ID_ADDR"),
    (0x1f98_0000, "HPC_2_ID_ADDR"),
    (0x1f98_0088, "SCSI2_BC_ADDR"),
    (0x1f98_008c, "SCSI2_CBP_ADDR"),
    (0x1f98_0090, "SCSI2_NBDP_ADDR"),
    (0x1f98_0094, "SCSI2_CTRL_ADDR"),
    (0x1f98_0098, "SCSI2_PNTR_ADDR"),
    (0x1f98_009c, "SCSI2_FIFO_ADDR"),
    (0x1f98_0122, "SCSI2A_ADDR"),
    (0x1f98_0126, "SCSI2D_ADDR"),
    (0x1fb0_0000, "HPC_1_ID_ADDR"),
    (0x1fb0_0088, "SCSI1_BC_ADDR"),
    (0x1fb0_008c, "SCSI1_CBP_ADDR"),
    (0x1fb0_0090, "SCSI1_NBDP_ADDR"),
    (0x1fb0_0094, "SCSI1_CTRL_ADDR"),
    (0x1fb0_0098, "SCSI1_PNTR_ADDR"),
    (0x1fb0_009c, "SCSI1_FIFO_ADDR"),
    (0x1fb0_0122, "SCSI1A_ADDR"),
    (0x1fb0_0126, "SCSI1D_ADDR"),
    (0x1fb8_0000, "HPC_0_ID_ADDR"),
    (0x1fb8_0088, "SCSI0_BC_ADDR"),
    (0x1fb8_008c, "SCSI0_CBP_ADDR"),
    (0x1fb8_0090, "SCSI0_NBDP_ADDR"),
    (0x1fb8_0094, "SCSI0_CTRL_ADDR"),
    (0x1fb8_0098, "SCSI0_PNTR_ADDR"),
    (0x1fb8_009c, "SCSI0_FIFO_ADDR"),
    (0x1fb8_00a8, "PAR_BC_ADDR"),
    (0x1fb8_00ac, "PAR_CBP_ADDR"),
    (0x1fb8_00b0, "PAR_NBDP_ADDR"),
    (0x1fb8_00b4, "PAR_CTRL_ADDR"),
    (0x1fb8_00c3, "HPC_ENDIAN"),
    (0x1fb8_0122, "SCSI0A_ADDR"),
    (0x1fb8_0126, "SCSI0D_ADDR"),
    (0x1fb8_0135, "PAR_SR_ADDR"),
    (0x1fb8_0180, "HPC1DMAWDCNT"),
    (0x1fb8_0184, "HPC1GIOADDL"),
    (0x1fb8_0188, "HPC1GIOADDM"),
    (0x1fb8_018c, "HPC1PBUSADD"),
    (0x1fb8_0190, "HPC1DMACTRL"),
    (0x1fb8_0194, "HPC1COUNTER"),
    (0x1fb8_0198, "HPC1HANDTX"),
    (0x1fb8_019c, "HPC1HANDRX"),
    (0x1fb8_01a0, "HPC1CINTSTAT"),
    (0x1fb8_01a4, "HPC1CINTMASK"),
    (0x1fb8_01b0, "HPC1MISCSR"),
    (0x1fb8_01b4, "HPC1BURSTCTL"),
    (0x1fb8_01bf, "CPU_AUX_CONTROL"),
    (0x1fb8_01c3, "LIO_0_ISR_ADDR"),
    (0x1fb8_01c7, "LIO_0_MASK_ADDR"),
    (0x1fb8_01cb, "LIO_1_ISR_ADDR"),
    (0x1fb8_01cf, "LIO_1_MASK_ADDR"),
    (0x1fb8_01d3, "VME_ISR_ADDR"),
    (0x1fb8_01d7, "VME_0_MASK_ADDR"),
    (0x1fb8_01db, "VME_1_MASK_ADDR"),
    (0x1fb8_01df, "PORT_CONFIG"),
    (0x1fb8_01e3, "TIMER_ACK_ADDR"),
    (0x1fb8_01f0, "PT_CLOCK_ADDR"),
    (0x1fb8_0d03, "DUART0B_CNTRL"),
    (0x1fb8_0d07, "DUART0B_DATA"),
    (0x1fb8_0d0b, "DUART0A_CNTRL"),
    (0x1fb8_0d0f, "DUART0A_DATA"),
    (0x1fb8_0d13, "DUART1B_CNTRL"),
    (0x1fb8_0d17, "DUART1B_DATA"),
    (0x1fb8_0d1b, "DUART1A_CNTRL"),
    (0x1fb8_0d1f, "DUART1A_DATA"),
    (0x1fb8_0d23, "DUART2B_CNTRL"),
    (0x1fb8_0d27, "DUART2B_DATA"),
    (0x1fb8_0d2b, "DUART2A_CNTRL"),
    (0x1fb8_0d2f, "DUART2A_DATA"),
    (0x1fb8_0d33, "HEADPHONE_MDAC_L"),
    (0x1fb8_0d37, "HEADPHONE_MDAC_R"),
    (0x1fb8_0e00, "RT_CLOCK_ADDR"),
    (0x1fbd_0000, "BOARD_REV_ADDR"),
    (0x1fbd_0004, "VIP12_CONFIG"),
    (0x1fbe_0000, "HPC1MEMORY"),
];

#[cfg(test)]
mod tests {
    use super::{bit_fields, is_ip12_mmio, symbol};
    use crate::address::PhysicalAddress;

    #[test]
    fn resolves_exact_register_symbols() {
        assert_eq!(
            symbol(PhysicalAddress::new(0x1fa0_0000)),
            Some("CPU_CONFIG")
        );
        assert!(is_ip12_mmio(PhysicalAddress::new(0x1fa0_0000)));
        assert_eq!(
            symbol(PhysicalAddress::new(0x1fb8_01bf)),
            Some("CPU_AUX_CONTROL")
        );
        assert!(bit_fields(PhysicalAddress::new(0x1fb8_01bf)).contains(&("CONSOLE_CS", 0x02)));
    }
}
