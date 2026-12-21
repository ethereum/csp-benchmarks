OUTPUT_ARCH(riscv)
ENTRY(_start)

MEMORY
{
    ROM (rx)  : ORIGIN = 0x00020000, LENGTH = 4M
    RAM (rw)  : ORIGIN = 0x10000000, LENGTH = 8M
}

PHDRS
{
    text PT_LOAD FLAGS(5); /* PF_R | PF_X */
    data PT_LOAD FLAGS(6); /* PF_R | PF_W */
}

SECTIONS
{
    .text : ALIGN(4)
    {
        *(.text._start .text._start.*)
        *(.text .text.*)
        . = ALIGN(4);
    } > ROM :text

    .rodata : ALIGN(16)
    {
        *(.rodata .rodata.*)
        *(.srodata .srodata.*)
        . = ALIGN(16);
    } > RAM :data

    .data : ALIGN(16)
    {
        PROVIDE(__global_pointer$ = . + 0x800);
        *(.sdata .sdata.*)
        *(.data .data.*)
        . = ALIGN(16);
    } > RAM :data

    .tdata : ALIGN(16)
    {
        PROVIDE(__tls_base = .);
        *(.tdata .tdata.*)
        . = ALIGN(16);
    } > RAM :data

    .tbss (NOLOAD) : ALIGN(16)
    {
        *(.tbss .tbss.*)
        . = ALIGN(16);
    } > RAM :data

    .bss (NOLOAD) : ALIGN(16)
    {
        *(.sbss .sbss.*)
        *(.bss .bss.*)
        *(COMMON)
        . = ALIGN(16);
        PROVIDE(_heap_start = .);
    } > RAM :data

    PROVIDE(_heap_end = ORIGIN(RAM) + LENGTH(RAM) - 256K);
    PROVIDE(_stack_top = ORIGIN(RAM) + LENGTH(RAM) - 16);

    /DISCARD/ :
    {
        *(.eh_frame*)
        *(.riscv.attributes)
        *(.comment)
    }
}
