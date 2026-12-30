ENTRY(ct_enable)
SECTIONS
{
    . = 0x1000;
    .image : { *(.text*) *(.rodata*) *(.srodata*) *(.data*) *(.sdata*) *(.sbss*) *(.bss*) *(COMMON) }
}
