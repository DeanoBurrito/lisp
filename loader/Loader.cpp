#include "Loader.h"
#include "Memman.h"
#include "Util.h"
#include <Elf.h>
#include <Maths.h>
#include <Memory.h>
#include <Limine.h>

//bit of assembly in the global scope - you love to see it
asm("\
.global KERNEL_BLOB_BEGIN \n\
.global KERNEL_BLOB_END \n\
.section .rodata \n\
.balign 0x10 \n\
KERNEL_BLOB_BEGIN: \n\
    .incbin \"build/kernel.elf\" \n\
KERNEL_BLOB_END: \n\
.previous \n\
");

extern "C"
{
    extern void LoaderExit(uintptr_t hhdmBase, uintptr_t jumpTarget); //defined in Entry.S
}

namespace Npl
{
    uintptr_t kernelPhysBase;
    uintptr_t kernelBase;
    uintptr_t kernelTop;
    uintptr_t kernelSlide;

    constexpr size_t SupportedBaseRevision = 2;

    namespace LimineMagic
    {
        constexpr LIMINE_BASE_REVISION(0)
        constexpr LIMINE_REQUESTS_START_MARKER
        constexpr LIMINE_REQUESTS_END_MARKER
    }

    static bool IsKernelValid()
    {
        sl::CNativePtr blob(KERNEL_BLOB_BEGIN);
        auto ehdr = blob.As<sl::Elf_Ehdr>();

        if (sl::memcmp(&ehdr->e_ident[sl::EI_MAG0], sl::ExpectedMagic, 4) != 0)
            return false;
        if (ehdr->e_machine != sl::EM_68K)
            return false;
        if (ehdr->e_type != sl::ET_EXEC && ehdr->e_type != sl::ET_DYN)
            return false;
        if (ehdr->e_ident[sl::EI_CLASS] != sl::ELFCLASS32)
            return false;
        if (ehdr->e_ident[sl::EI_DATA] != sl::ELFDATA2MSB)
            return false;
        if (ehdr->e_phentsize != sizeof(sl::Elf_Phdr))
            return false;

        return true;
    }

    static void SetKernelSlide()
    {
        kernelSlide = 0; //TODO: KASLR
        NPL_LOG("Setting kernel slide: %tu, effective load window 0x%tx->0x%tx\r\n", 
            kernelSlide, kernelBase + kernelSlide, kernelTop + kernelSlide);
    }

    static bool DoRelocation(bool isRela, const sl::Elf_Rela* r, const sl::Elf_Sym* symTable)
    {
        const auto type = ELF_R_TYPE(r->r_info);
        const uintptr_t b = kernelSlide;
        const uintptr_t p = b + r->r_offset;
        const uintptr_t s = symTable[ELF_R_SYM(r->r_info)].st_value;

        uintptr_t a = 0;
        if (isRela)
            a = r->r_addend;
        else
        {
            const auto op = sl::ComputeRelocation(type, 0, b, s);
            if (op.length == 0)
            {
                NPL_LOG("Relocation %p failed, unknown type %u", r, type);
                return false;
            }
            sl::memcopy(reinterpret_cast<void*>(p), &a, op.length);
        }

        const auto op = sl::ComputeRelocation(type, a, b, s);
        if (op.usedSymbol && s == 0)
        {
            NPL_LOG("Relocation %p failed, referenced external symbol", r);
            return false;
        }
        if (op.length == 0)
        {
            NPL_LOG("Relocation %p failed, unknown type %u", r, type);
            return false;
        }

        sl::memcopy(&op.value, reinterpret_cast<void*>(p), op.length);
        return true;
    }

    static bool DoKernelRelocations(sl::CNativePtr blob)
    { 
        auto ehdr = blob.As<sl::Elf_Ehdr>();
        const sl::Elf_Dyn* dyn = [=]() -> const sl::Elf_Dyn*
        {
            auto phdrs = blob.As<sl::Elf_Phdr>(ehdr->e_phoff);
            for (size_t i = 0; i < ehdr->e_phnum; i++)
            {
                if (phdrs[i].p_type != sl::PT_DYNAMIC)
                    continue;
                if (phdrs[i].p_filesz == 0)
                    return nullptr;
                return blob.Offset(phdrs[i].p_offset).As<const sl::Elf_Dyn>();
            }
            return nullptr;
        }();

        if (dyn == nullptr)
        {
            NPL_LOG("Kernel has no valid dynamic segment.\r\n");
            return true;
        }
        NPL_LOG("Kernel dynamic segment at %p\r\n", dyn);

        const sl::Elf_Sym* symTable;
        const uint8_t* pltRelocs;
        size_t pltRelocSize = 0;
        bool pltUsesRela = false;
        const sl::Elf_Rela* relas;
        const sl::Elf_Rel* rels;
        size_t relaCount = 0;
        size_t relCount = 0;

        for (auto scan = dyn; scan->d_tag != sl::DT_NULL; scan++)
        {
            switch (scan->d_tag)
            {
            case sl::DT_NEEDED: 
                NPL_LOG("Kernel has a DT_NEEDED tag, aborting load");
                return false;
            case sl::DT_SYMTAB:
                symTable = reinterpret_cast<const sl::Elf_Sym*>(scan->d_ptr + kernelSlide);
                break;
            case sl::DT_JMPREL:
                pltRelocs = reinterpret_cast<const uint8_t*>(scan->d_ptr + kernelSlide);
                break;
            case sl::DT_PLTRELSZ:
                pltRelocSize = scan->d_val;
                break;
            case sl::DT_PLTREL:
                pltUsesRela = (scan->d_val == sl::DT_RELA);
                break;
            case sl::DT_RELA:
                relas = reinterpret_cast<const sl::Elf_Rela*>(scan->d_ptr + kernelSlide);
                break;
            case sl::DT_REL:
                rels = reinterpret_cast<const sl::Elf_Rel*>(scan->d_ptr + kernelSlide);
                break;
            case sl::DT_RELASZ:
                relaCount = scan->d_val / sizeof(sl::Elf_Rela);
                break;
            case sl::DT_RELSZ:
                relCount = scan->d_val / sizeof(sl::Elf_Rel);
                break;
            default:
                continue;
            }
        }

        size_t failedCount = 0;
        for (size_t i = 0; i < relCount; i++)
        {
            if (!DoRelocation(false, reinterpret_cast<const sl::Elf_Rela*>(&rels[i]), symTable))
                failedCount++;
        }
        for (size_t i = 0; i < relaCount; i++)
        {
            if (!DoRelocation(true, &relas[i], symTable))
                failedCount++;
        }

        size_t pltCount = 0;
        for (size_t off = 0; off < pltRelocSize;)
        {
            auto rela = reinterpret_cast<const sl::Elf_Rela*>(pltRelocs + off);
            if (!DoRelocation(pltUsesRela, rela, symTable))
                failedCount++;

            off += pltUsesRela ? sizeof(sl::Elf_Rela) : sizeof(sl::Elf_Rel);
            pltCount++;
        }

        if (failedCount != 0)
        {
            NPL_LOG("Kernel relocations done: %zu/%zu failed.", failedCount, relCount + relaCount + pltCount);
            return false;
        }

        NPL_LOG("Kernel relocations done: rel=%zu, rela=%zu, plt=%zu\r\n", relCount, relaCount, pltCount);
        return true;
    }

    static uint64_t* FindInKernel(const uint64_t* pattern, size_t count, uintptr_t begin, uintptr_t end)
    {
        const size_t patternSize = count * sizeof(uint64_t);
        for (uintptr_t scan = sl::AlignUp(begin, 8); scan + patternSize <= end; scan += 8)
        {
            if (sl::memcmp(reinterpret_cast<const void*>(scan), pattern, patternSize) == 0)
                return reinterpret_cast<uint64_t*>(scan);
        }

        return nullptr;
    }

    bool ProbeKernel()
    {
        NPL_LOG("Probing kernel ...\r\n");
        if (!IsKernelValid())
        {
            NPL_LOG("Aborting load: kernel image invalid.\r\n");
            return false;
        }

        kernelBase = ~0;
        kernelTop = 0;
        sl::CNativePtr blob(KERNEL_BLOB_BEGIN);
        auto ehdr = blob.As<sl::Elf_Ehdr>();

        const size_t phdrCount = ehdr->e_phnum;
        auto phdrs = blob.Offset(ehdr->e_phoff).As<sl::Elf_Phdr>();
        for (size_t i = 0; i < phdrCount; i++)
        {
            if (phdrs[i].p_type != sl::PT_LOAD || phdrs[i].p_memsz == 0)
                continue;

            if (phdrs[i].p_vaddr < kernelBase)
                kernelBase = phdrs[i].p_vaddr;
            if (phdrs[i].p_vaddr + phdrs[i].p_memsz > kernelTop)
                kernelTop = phdrs[i].p_vaddr + phdrs[i].p_memsz;
        }
        NPL_LOG("Kernel image requests load window: 0x%tx->0x%tx\r\n", kernelBase, kernelTop);

        if (kernelBase < 0x8000'0000 || kernelTop < kernelBase)
        {
            NPL_LOG("Kernel image has requested a bad load window, aborting load.");
            return false;
        }

        SetKernelSlide();

        return true;
    }

    size_t GetMaxHhdmSize()
    {
        const size_t imageSize = sl::AlignUp(kernelTop - kernelBase, PageSize);
        const size_t hardLimit = 0x8000'0000 - imageSize;
        const size_t belowKernel = sl::AlignDown(kernelBase + kernelSlide, PageSize) - HhdmBase;

        return sl::Min(hardLimit, belowKernel);
    }

    bool LoadKernel()
    {
        NPL_LOG("Loading kernel ...\r\n");

        sl::CNativePtr blob(KERNEL_BLOB_BEGIN);
        auto ehdr = blob.As<sl::Elf_Ehdr>();
        const size_t phdrCount = ehdr->e_phnum;
        auto phdrs = blob.Offset(ehdr->e_phoff).As<sl::Elf_Phdr>();

        kernelPhysBase = []()
        {
            const size_t allocSize = sl::AlignUp(kernelTop, PageSize) - sl::AlignDown(kernelBase, PageSize);
            return AllocPages(allocSize / PageSize, MemoryType::KernelModules);
        }();
        if (kernelPhysBase == 0)
            Panic(PanicReason::LoadAllocFailure);
        NPL_LOG("Kernel physical base: 0x%tx\r\n", kernelPhysBase);

        sl::NativePtr slate = MapMemory(kernelTop - kernelBase, kernelBase + kernelSlide, kernelPhysBase);
        for (size_t i = 0; i < phdrCount; i++)
        {
            const sl::Elf_Phdr phdr = phdrs[i];
            if (phdr.p_type != sl::PT_LOAD || phdr.p_memsz == 0)
                continue;

            void* dest = slate.Offset(phdr.p_vaddr - kernelBase).ptr;
            sl::memcopy(blob.Offset(phdr.p_offset).ptr, dest, phdr.p_filesz);
            const size_t zeroes = phdr.p_memsz - phdr.p_filesz;
            if (zeroes != 0)
                sl::memset(sl::NativePtr(dest).Offset(phdr.p_filesz).ptr, 0, zeroes);

            NPL_LOG("Segment %zu loaded at %p, 0x%x bytes, 0x%zx zeroes appended.\r\n", i,
                dest, phdr.p_filesz, zeroes);
        }
        
        return DoKernelRelocations(blob);
    }

    void HandleBaseRevision()
    {
        const uintptr_t begin = kernelBase + kernelSlide;
        const uintptr_t end = kernelTop + kernelSlide;

        //find and handle base revision.
        uint64_t* tag = FindInKernel(LimineMagic::limine_base_revision, 2,
            begin, end);
        if (tag != nullptr && reinterpret_cast<uintptr_t>(tag + 3) > end)
            tag = nullptr;

        if (tag == nullptr)
            NPL_LOG("No base revision tag found, assuming 0.\r\n");
        else if (tag[2] <= SupportedBaseRevision)
        {
            NPL_LOG("Kernel requested base revision %u, supported.\r\n",
                (unsigned)tag[2]);
            tag[2] = 0;
        }
        else
        {
            NPL_LOG("Kernel requested unsupported base revision %u (max is %u)."
                "\r\n", (unsigned)tag[2], (unsigned)SupportedBaseRevision);
        }

        //find and honour request delimiters.
        requestsBegin = begin;
        requestsEnd = end;

        constexpr auto& startMarker = LimineMagic::limine_requests_start_marker;
        constexpr auto& endMarker = LimineMagic::limine_requests_end_marker;
        const size_t startMarkerCount = sizeof(startMarker) / sizeof(uint64_t);
        const size_t endMarkerCount = sizeof(endMarker) / sizeof(uint64_t);

        auto start = FindInKernel(startMarker, startMarkerCount, begin, end);
        if (start != nullptr)
        {
            requestsBegin = reinterpret_cast<uintptr_t>(start + startMarkerCount);

            const auto stop = FindInKernel(endMarker, endMarkerCount,
                requestsBegin, end);
            if (stop != nullptr)
                requestsEnd = reinterpret_cast<uintptr_t>(stop);

            NPL_LOG("Kernel has request delimiters: 0x%tx->0x%tx.\r\n",
                requestsBegin, requestsEnd);
        }
    }

    void ExecuteKernel()
    {
        NPL_LOG("Loader finished, jumping to kernel. Bye!\r\n");

        sl::CNativePtr blob(KERNEL_BLOB_BEGIN);
        LoaderExit(HhdmBase, blob.As<sl::Elf32_Ehdr>()->e_entry + kernelSlide);
    }

    void GetKernelBases(uint64_t* phys, uint64_t* virt)
    {
        *phys = kernelPhysBase;
        *virt = sl::AlignDown(kernelBase, PageSize) + kernelSlide;
    }

    LbpRequest* LbpNextRequest(LbpRequest* current)
    {
        constexpr uint64_t CommonMagic[] = { LIMINE_COMMON_MAGIC };

        //kernel requests *might* be smaller than LbpRequest if they only use
        //a `void*` for the response pointer, which would a request at the end
        //of the delimited range not being processed, so this accounts for that.
        constexpr size_t MinRequestSize = offsetof(LbpRequest, response) 
            + sizeof(void*);

        uintptr_t scan = requestsBegin;
        if (current != nullptr)
            scan = reinterpret_cast<uintptr_t>(current) + 8;
        scan = sl::AlignUp(scan, 8);

        for (; scan + MinRequestSize <= requestsEnd; scan += 8)
        {
            LbpRequest* req = reinterpret_cast<LbpRequest*>(scan);
            if (req->id[0] != CommonMagic[0] || req->id[1] != CommonMagic[1])
                continue;

            return req;
        }

        return nullptr;
    }
}
