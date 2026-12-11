#include "Util.h"
#include <Maths.h>

#ifdef NPL_ENABLE_LOGGING
#define NANOPRINTF_USE_FIELD_WIDTH_FORMAT_SPECIFIERS 1
#define NANOPRINTF_USE_PRECISION_FORMAT_SPECIFIERS 1
#define NANOPRINTF_USE_FLOAT_FORMAT_SPECIFIERS 0
#define NANOPRINTF_USE_LARGE_FORMAT_SPECIFIERS 1
#define NANOPRINTF_USE_BINARY_FORMAT_SPECIFIERS 0
#define NANOPRINTF_USE_WRITEBACK_FORMAT_SPECIFIERS 0

#define NANOPRINTF_IMPLEMENTATION
#include <NanoPrintf.h>
#endif

namespace Npl
{
    void Panic(PanicReason r)
    {
        NPL_LOG("LOADER PANIC: %u", (unsigned)r);
        asm("clr %d1; add #0xDEAD, %d1");
        asm("clr %d2; add #0xDEAD, %d2");
        asm("clr %d3; add #0xDEAD, %d3");
        while (true)
            asm("stop #0x2700");
        __builtin_unreachable();
    }

    constexpr size_t ReasonableSearchCount = 50;

    static uintptr_t BootInfoBegin()
    {
        //source: qemu sources (any version).
        return sl::AlignUp((uintptr_t)LOADER_BLOB_END, 2);
    }

    void GetBootInfoBounds(uintptr_t* base, uintptr_t* top)
    {
        sl::CNativePtr scan = BootInfoBegin();
        *base = scan.raw;

        for (size_t i = 0; i < ReasonableSearchCount; i++)
        {
            auto tag = scan.As<BootInfoTag>();

            if (tag->type == BootInfoType::Last || tag->size < sizeof(BootInfoTag))
            {
                scan = scan.Offset(sizeof(BootInfoTag));
                break;
            }
            scan = scan.Offset(tag->size);
        }

        *top = scan.raw;
    }

    sl::CNativePtr FindBootInfoTag(BootInfoType type, sl::CNativePtr begin)
    {
        if (begin.ptr == nullptr)
            begin = BootInfoBegin();

        for (size_t i = 0; i < ReasonableSearchCount; i++)
        {
            auto tag = begin.As<BootInfoTag>();
            if (tag->type == BootInfoType::Last)
                return nullptr;
            if (tag->type == type)
                return begin;
            begin = begin.Offset(tag->size);
        }

        return nullptr;
    }

#ifdef NPL_ENABLE_LOGGING
    sl::NativePtr uart = nullptr;

    void UartWrite(int c, void* ignored)
    {
        (void)ignored;
        if (uart.ptr != nullptr)
            uart.Write<uint32_t>(c); //registers are 32-bits wide
    }
#endif
}

static uint64_t DivMod64(uint64_t n, uint64_t d, uint64_t* rem)
{
    //fast path: 68k cpus can do 32-bit division in hardware.
    if ((n >> 32) == 0 && (d >> 32) == 0 && d != 0)
    {
        const uint32_t n32 = static_cast<uint32_t>(n);
        const uint32_t d32 = static_cast<uint32_t>(d);
        if (rem != nullptr)
            *rem = n32 % d32;
        return n32 / d32;
    }

    //slow path: no hardware support for these, do it via long division.
    uint64_t q = 0;
    uint64_t r = 0;
    for (size_t i = 0; i < 64; i++)
    {
        r = (r << 1) | (n >> 63);
        n <<= 1;
        q <<= 1;

        if (r >= d)
        {
            r -= d;
            q |= 1;
        }
    }

    if (rem != nullptr)
        *rem = r;

    return q;
}

extern "C"
{
    //these are needed by nanoprintf's large format specifiers, and I dont want
    //require linking (or having built!) libgcc/compiler_rt.
    uint64_t __udivdi3(uint64_t n, uint64_t d)
    {
        return DivMod64(n, d, nullptr);
    }

    uint64_t __umoddi3(uint64_t n, uint64_t d)
    {
        uint64_t rem;
        DivMod64(n, d, &rem);
        return rem;
    }
}
