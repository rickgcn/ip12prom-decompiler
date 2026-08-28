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
    (0x1fb8_0122, "SCSI0A_ADDR"),
    (0x1fb8_0126, "SCSI0D_ADDR"),
    (0x1fb8_0135, "PAR_SR_ADDR"),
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
    (0x1fb8_0d03, "DUART0"),
    (0x1fb8_0d13, "DUART1"),
    (0x1fb8_0d23, "DUART2"),
    (0x1fb8_0d33, "DUART3"),
    (0x1fbd_0000, "BOARD_REV_ADDR"),
    (0x1fbd_0004, "VIP12_CONFIG"),
    (0x1fbe_0000, "HPC1MEMORY"),
];

#[cfg(test)]
mod tests {
    use super::{is_ip12_mmio, symbol};
    use crate::address::PhysicalAddress;

    #[test]
    fn resolves_exact_register_symbols() {
        assert_eq!(
            symbol(PhysicalAddress::new(0x1fa0_0000)),
            Some("CPU_CONFIG")
        );
        assert!(is_ip12_mmio(PhysicalAddress::new(0x1fa0_0000)));
    }
}
