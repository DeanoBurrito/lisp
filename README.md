# Limine (boot protocol) In Silly Places

This is a boot shim for the qemu m68k 'virt' machine, enabling limine protocol kernels to run on this platform. Please note that this project is entirely separate to the limine bootloader and mainstream limine protocol - if you're using this shim please dont ask for help upstream or bother actual limine devs.

## Changes to Original LBP Specification

- All pointers are now machine-word sized, rather than always 64-bit. This means for 32-bit platforms (m68k) pointers are 32-bits wide. While this was not *necessary*, it is convinient for the kernel and loader when iterating through arrays of pointers, like the memory map.
- The kernel is still requried to be in the upper 2G of virtual memory, however it's recommended the kernel lives as high as possible as the higher half begins at 2G/-2G/0x8000'0000. The HHDM will be limited in size based on the base of the kernel image (the image is expected to be above the HHDM), so loading the kernel higher allows for more ram in the system. Loading the kernel at -2G will result in the loader panicking as the HHDM is limited to 0 pages.
- Base revisions up to 2 are supported, including request delimiters.
- The kernel **must** be a 32-bit elf.

It's also worth noting that LBP requests in the kernel (as well as the base revision tag and request start/end markers) must still be 8-byte aligned. This won't happen naturally with the default m68k ABI, so be sure to do this yourself (with `alignas(8)` or `__attribute__((aligned(8)))`).

### SMP Feature

The loader does not support SMP, but this feature still has a defined response. For now it will always return info about exactly one processor.

### Paging Mode Feature

The following values are added for m68k:

```c
#define LIMINE_PAGING_MODE_M68K_4K 0
#define LIMINE_PAGING_MODE_M68K_8K 1
```

No flags are currently defined. The default value (if no request is present) is `LIMINE_PAGING_MODE_M68K_4K`.

### M68K BootInfo Tags Feature

This is a new feature defined by this project, not found upstream. It allows the kernel to request the location of the boot info tags provided to the bootloader. The tags are placed in reserved memory, will be mapped via the HHDM and the address is provided with the HHDM offset applied. The `size` field of the request includes the terminating tag, and the format is as the standard m68k layout (see https://elixir.bootlin.com/linux/v7.3.6/source/arch/m68k/include/uapi/asm/bootinfo.h and nearby files).

```c
#define LIMINE_M68K_BOOTINFO_REQUEST { LIMINE_COMMON_MAGIC, 0xe40296c0caab9b14, 0xcf204ce756000ff0 }

struct limine_m68k_bootinfo_response {
    uint64_t revision;
    LIMINE_PTR(void *) address;
    uint64_t size;
};

struct limine_m68k_bootinfo_request {
    uint64_t id[4];
    uint64_t revision;
    LIMINE_PTR(struct limine_m68k_bootinfo_response *) response;
};
```

## Usage

Building the shim requires GNU make and a cross compiler targetting `m68k-elf`. Both GCC and clang can be used, clang will need to be passed the `--target=m68k-elf` option.

After cloning this repository, open the root makefile for editing. You'll need to populate the `KERNEL_BLOB` field with the path to your kernel, as the kernel is embedded into the loader at compile-time. You will also need to fill in the cross compiler options (`X_CXX_BIN` for the C++ compiler, `X_LD_BIN` for the linker and `X_AS_BIN` for the assembler). If you're using GCC, point these to your cross compiler binaries, if you're using clang you can simply write `clang --target=m68k-elf`.

You'll also need to run `make bootstrap` to download some dependencies. This can also be re-run at anytime to fetch updated versions.

At this point, you should be ready to execute `make`/`make all` to build the loader. If all goes well, you will find a file at `loader/build/loader-m68k.elf` ready to pass to qemu via the `-kernel` flag.

## Configuration

The loader has limited configuration support, all of which is done via the build system. The available options are listed below:

- `NPL_ENABLE_LOGGING`: any defined value will allow the loader to output over the goldfish tty device while booting. If undefined no logs will be visible. Defined in `loader/Makefile` by default.
- `NPL_KERNEL_CMDLINE`: allows specifying the command line field of the limine protocol kernel file response. If undefined an empty string (but non-null) string is used.
- `NPL_INITRD_CMDLINE`: like `KERNEL_CMDLINE` but for the initrd, which is passed as the first/only limine module response.
- `NPL_ENABLE_KASLR`: defaults to defined (in `loader/Makefile`), allows the loader to apply a random offset to relocable kernels. Has no effect on non-relocatable kernels.
- `NPL_KASLR_RESERVE`: if defined (not by default) allows specifying the range of the higher half address space that the HHDM is prevented from using; it is reserved for the kernel image and it's slide. If undefined it defaults to 8MiB.

## Future Plans

- Actually implement support for 8K pages, right now this does nothing.
