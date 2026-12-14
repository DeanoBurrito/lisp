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
    //defined in Entry.S
    extern void LoaderExit(uintptr_t hhdmBase, uintptr_t jumpTarget);
}

namespace Npl
{
    struct DynamicInfo
    {
        bool present;
        bool isPie;
        bool hasSymTable;
        bool pltUsesRela;
        uintptr_t symTable;
        const sl::Elf_Rel* rels;
        const sl::Elf_Rela* relas;
        size_t relCount;
        size_t relaCount;
        const uint8_t* pltRelocs;
        size_t pltRelocSize;
    };

    
    constexpr size_t SupportedBaseRevision = 2;
    constexpr size_t KernelTopGuard = PageSize;
    constexpr uintptr_t RelocatableKernelTop = static_cast<uintptr_t>(0) 
        - KernelTopGuard;
    
#ifdef NPL_ENABLE_KASLR
    #ifndef NPL_KASLR_RESERVE
        #define NPL_KASLR_RESERVE (8 << 20)
    #endif

    constexpr size_t KaslrReserve = sl::AlignUp(
        static_cast<size_t>(NPL_KASLR_RESERVE), PageSize);
#else
    constexpr size_t KaslrReserve = 0;
#endif

    namespace LimineMagic
    {
        constexpr LIMINE_BASE_REVISION(0)
        constexpr LIMINE_REQUESTS_START_MARKER
        constexpr LIMINE_REQUESTS_END_MARKER
    }
    
    uintptr_t kernelPhysBase;
    uintptr_t kernelBase;
    uintptr_t kernelTop;
    uintptr_t kernelSlide;
    size_t kernelImageSize;
    size_t kernelAlign;
    bool kernelRelocatable;
    uintptr_t requestsBegin;
    uintptr_t requestsEnd;
    DynamicInfo kernelDynamic;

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

    static const void* GetAddressInBlob(uintptr_t vaddr, size_t length)
    {
        sl::CNativePtr blob(KERNEL_BLOB_BEGIN);
        auto ehdr = blob.As<sl::Elf_Ehdr>();
        auto phdrs = blob.Offset(ehdr->e_phoff).As<sl::Elf_Phdr>();

        for (size_t i = 0; i < ehdr->e_phnum; i++)
        {
            if (phdrs[i].p_type != sl::PT_LOAD || vaddr < phdrs[i].p_vaddr)
                continue;

            const size_t offset = vaddr - phdrs[i].p_vaddr;
            if (offset > phdrs[i].p_filesz || length > phdrs[i].p_filesz - 
                offset)
                continue;

            return blob.Offset(phdrs[i].p_offset + offset).ptr;
        }

        return nullptr;
    }

    static bool ParseDynamicSegment(DynamicInfo& info)
    {
        info = {};
        sl::CNativePtr blob(KERNEL_BLOB_BEGIN);
        auto ehdr = blob.As<sl::Elf_Ehdr>();
        auto phdrs = blob.Offset(ehdr->e_phoff).As<sl::Elf_Phdr>();

        const sl::Elf_Dyn* dyn = nullptr;
        size_t dynCount = 0;
        for (size_t i = 0; i < ehdr->e_phnum; i++)
        {
            if (phdrs[i].p_type != sl::PT_DYNAMIC || phdrs[i].p_filesz == 0)
                continue;

            dyn = blob.Offset(phdrs[i].p_offset).As<const sl::Elf_Dyn>();
            dynCount = phdrs[i].p_filesz / sizeof(sl::Elf_Dyn);
            break;
        }
        if (dyn == nullptr)
            return true;

        info.present = true;

        uintptr_t relsAddr = 0;
        uintptr_t relasAddr = 0;
        uintptr_t pltAddr = 0;
        size_t relsSize = 0;
        size_t relasSize = 0;
        for (size_t i = 0; i < dynCount && dyn[i].d_tag != sl::DT_NULL; i++)
        {
            switch (dyn[i].d_tag)
            {
            case sl::DT_NEEDED:
                NPL_LOG("Kernel has a DT_NEEDED tag, aborting load.\r\n");
                return false;
            case sl::DT_FLAGS_1:
                info.isPie = (dyn[i].d_val & sl::DF_1_PIE) != 0;
                break;
            case sl::DT_SYMTAB:
                info.hasSymTable = true;
                info.symTable = dyn[i].d_ptr;
                break;
            case sl::DT_JMPREL:
                pltAddr = dyn[i].d_ptr;
                break;
            case sl::DT_PLTRELSZ:
                info.pltRelocSize = dyn[i].d_val;
                break;
            case sl::DT_PLTREL:
                info.pltUsesRela = (dyn[i].d_val == sl::DT_RELA);
                break;
            case sl::DT_RELA:
                relasAddr = dyn[i].d_ptr;
                break;
            case sl::DT_RELASZ:
                relasSize = dyn[i].d_val;
                break;
            case sl::DT_REL:
                relsAddr = dyn[i].d_ptr;
                break;
            case sl::DT_RELSZ:
                relsSize = dyn[i].d_val;
                break;
            }
        }

        info.relCount = relsSize / sizeof(sl::Elf_Rel);
        info.relaCount = relasSize / sizeof(sl::Elf_Rela);
        info.rels = static_cast<const sl::Elf_Rel*>(
            GetAddressInBlob(relsAddr, relsSize));
        info.relas = static_cast<const sl::Elf_Rela*>(
            GetAddressInBlob(relasAddr, relasSize));
        info.pltRelocs = static_cast<const uint8_t*>(
            GetAddressInBlob(pltAddr, info.pltRelocSize));

        bool abort = false;
        abort |= relsSize != 0 && info.rels == nullptr;
        abort |= relasSize != 0 && info.relas == nullptr;
        abort |= info.pltRelocSize != 0 && info.pltRelocs == nullptr;
        if (abort)
        {
            NPL_LOG("Aborting load: malformed relocation tables.\r\n");
            return false;
        }

        return true;
    }

    static uintptr_t AlignBaseDown(uintptr_t base)
    {
        uintptr_t phase = sl::AlignDown(kernelBase, PageSize) % kernelAlign;

        return sl::AlignDown(base - phase, kernelAlign) + phase;
    }

    static uintptr_t AlignBaseUp(uintptr_t base)
    {
        uintptr_t phase = sl::AlignDown(kernelBase, PageSize) % kernelAlign;

        return sl::AlignUp(base - phase, kernelAlign) + phase;
    }

    static void SetKernelSlide(uintptr_t newBase)
    {
        kernelSlide = newBase - sl::AlignDown(kernelBase, PageSize);

        NPL_LOG("Setting kernel slide: 0x%tx, effective load window "
            "0x%tx->0x%tx\r\n", kernelSlide, kernelBase + kernelSlide,
            kernelTop + kernelSlide);
    }

    static uint32_t GetBootRandom()
    {
        auto tag = FindBootInfoTag(BootInfoType::RngSeed);
        if (tag.ptr == nullptr)
            return 0;

        const size_t tagSize = tag.As<BootInfoTag>()->size;
        auto seed = tag.Offset(sizeof(BootInfoTag));
        const size_t maxLen = tagSize - sl::Min<size_t>(tagSize, sizeof(BootInfoTag) + 2);
        const size_t len = sl::Min<size_t>(seed.Read<uint16_t>(), maxLen);
        auto bytes = seed.Offset(2).As<const uint8_t>();

        //fnv1a
        uint32_t hash = 2166136261;
        for (size_t i = 0; i < len; i++)
        {
            hash ^= bytes[i];
            hash *= 16777619;
        }

        return len == 0 ? 0 : hash;
    }

    static void RandomizeKernelSlide()
    {
#ifdef NPL_ENABLE_KASLR
        if (!kernelRelocatable)
            return;

        const uintptr_t low = AlignBaseUp(
            sl::AlignUp(HhdmBase + GetCurrentHhdmLength(), PageSize));
        const uintptr_t high = AlignBaseDown(
            RelocatableKernelTop - kernelImageSize);

        if (low >= high)
        {
            NPL_LOG("KASLR skipped: not enough space to slide kernel.\r\n");
            return;
        }

        const uint32_t random = GetBootRandom();
        if (random == 0)
        {
            NPL_LOG("KASLR skipped: no random seed available.\r\n");
            return;
        }

        const size_t slots = (high - low) / kernelAlign + 1;
        NPL_LOG("KASLR: kernel base range 0x%tx->0x%tx (%zu slots of 0x%zx)\r\n",
            low, high, slots, kernelAlign);

        SetKernelSlide(low + (random % slots) * kernelAlign);
#endif
    }

    static bool ResolveSymbol(size_t index, uintptr_t& value)
    {
        value = 0;

        if (index == 0)
            return true;
        if (!kernelDynamic.hasSymTable)
            return false;

        const uintptr_t symAddr = kernelDynamic.symTable + index 
            * sizeof(sl::Elf_Sym);
        auto sym = static_cast<const sl::Elf_Sym*>(
            GetAddressInBlob(symAddr, sizeof(sl::Elf_Sym)));

        if (sym == nullptr)
            return false;
        if (sym->st_shndx == sl::SHN_UNDEF)
            return ELF_ST_BIND(sym->st_info) == sl::STB_WEAK;

        value = sym->st_value;
        if (sym->st_shndx != sl::SHN_ABS)
            value += kernelSlide;

        return true;
    }

    static bool ProcessRelocation(bool apply, bool isRela,
        const sl::Elf_Rela* r)
    {
        const auto type = ELF_R_TYPE(r->r_info);
        const size_t symIndex = ELF_R_SYM(r->r_info);

        const auto shape = sl::ComputeRelocation(type, 0, 0, 0);
        if (shape.length == 0)
        {
            NPL_LOG("Relocation at 0x%tx has unsupported type %u.\r\n",
                (uintptr_t)r->r_offset, type);

            return false;
        }

        if (r->r_offset < kernelBase || r->r_offset > kernelTop
            || kernelTop - r->r_offset < shape.length)
        {
            NPL_LOG("Relocation at 0x%tx is outside of the kernel image.\r\n",
                (uintptr_t)r->r_offset);

            return false;
        }

        uintptr_t s = 0;
        if (shape.usedSymbol && !ResolveSymbol(symIndex, s))
        {
            NPL_LOG("Relocation at 0x%tx has unresolvable symbol %zu.\r\n",
                (uintptr_t)r->r_offset, symIndex);

            return false;
        }

        if (!apply)
            return true;

        void* p = reinterpret_cast<void*>(r->r_offset + kernelSlide);
        uintptr_t a = 0;
        if (isRela)
            a = r->r_addend;
        else
            sl::memcopy(p, &a, shape.length);

        const auto op = sl::ComputeRelocation(type, a, kernelSlide, s);
        sl::memcopy(&op.value, p, op.length);

        return true;
    }

    static size_t ProcessRelocations(bool apply)
    {
        const DynamicInfo& dyn = kernelDynamic;
        size_t failedCount = 0;

        for (size_t i = 0; i < dyn.relCount; i++)
        {
            auto rel = reinterpret_cast<const sl::Elf_Rela*>(&dyn.rels[i]);
            if (!ProcessRelocation(apply, false, rel))
                failedCount++;
        }

        for (size_t i = 0; i < dyn.relaCount; i++)
        {
            if (!ProcessRelocation(apply, true, &dyn.relas[i]))
                failedCount++;
        }

        const size_t entSize = dyn.pltUsesRela 
            ? sizeof(sl::Elf_Rela) : sizeof(sl::Elf_Rel);
        for (size_t off = 0; off + entSize <= dyn.pltRelocSize; off += entSize)
        {
            auto r = reinterpret_cast<const sl::Elf_Rela*>(dyn.pltRelocs + off);

            if (!ProcessRelocation(apply, dyn.pltUsesRela, r))
                failedCount++;
        }

        return failedCount;
    }

    static bool DoKernelRelocations()
    {
        if (!kernelDynamic.present)
        {
            NPL_LOG("Kernel has no dynamic segment, no relocs to apply.\r\n");

            return true;
        }

        const size_t pltEntSize = kernelDynamic.pltUsesRela
            ? sizeof(sl::Elf_Rela) : sizeof(sl::Elf_Rel);
        const size_t total = kernelDynamic.relCount + kernelDynamic.relaCount
            + kernelDynamic.pltRelocSize / pltEntSize;

        const size_t failedCount = ProcessRelocations(true);
        if (failedCount != 0)
        {
            NPL_LOG("Kernel relocations done: %zu/%zu failed.\r\n",
                failedCount, total);

            return false;
        }

        NPL_LOG("Kernel relocations done: rel=%zu, rela=%zu, plt=%zu\r\n",
            kernelDynamic.relCount, kernelDynamic.relaCount,
            kernelDynamic.pltRelocSize / pltEntSize);

        return true;
    }

    static uint64_t* FindInKernel(const uint64_t* pattern, size_t count,
        uintptr_t begin, uintptr_t end)
    {
        const size_t patternSize = count * sizeof(uint64_t);
        for (uintptr_t scan = sl::AlignUp(begin, 8); scan + patternSize <= end;
            scan += 8)
        {
            const auto result = sl::memcmp(reinterpret_cast<const void*>(scan),
                pattern, patternSize);

            if (result == 0)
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
        kernelAlign = PageSize;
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
            if (phdrs[i].p_align > kernelAlign)
                kernelAlign = phdrs[i].p_align;
        }
        NPL_LOG("Kernel image requests load window: 0x%tx->0x%tx\r\n",
            kernelBase, kernelTop);

        if (kernelTop < kernelBase)
        {
            NPL_LOG("Kernel image has a bad load window, aborting load.\r\n");
            return false;
        }
        kernelImageSize = sl::AlignUp(kernelTop, PageSize) 
            - sl::AlignDown(kernelBase, PageSize);

        //check relocations now and fail early if it would break something
        //(hhdm, kernel image location).
        if (!ParseDynamicSegment(kernelDynamic))
            return false;
        if (kernelDynamic.present)
        {
            const size_t badRelocs = ProcessRelocations(false);
            if (badRelocs != 0)
            {
                NPL_LOG("Kernel has %zu relocations that can't be applied, "
                    "aborting load.\r\n", badRelocs);
                return false;
            }
        }

        //check if the kernel is relocatable: ET_DYN or ET_EXEC with PIE set 
        //(which bfd.ld does because it is silly).
        kernelRelocatable = false;
        if (kernelDynamic.present && ehdr->e_type == sl::ET_DYN)
            kernelRelocatable = true;
        else if (kernelDynamic.present && kernelDynamic.isPie)
            kernelRelocatable = true;

        if (kernelRelocatable)
        {
            constexpr size_t MinHhdmSize = 16 << 20;
            constexpr size_t MaxAlign = 16 << 20;

            if ((kernelAlign & (kernelAlign - 1)) != 0 || kernelAlign >MaxAlign)
            {
                NPL_LOG("Relocatable kernel has bad segment alignment (0x%zx),"
                    "aborting load.\r\n", kernelAlign);
                return false;
            }

            if (kernelImageSize + kernelAlign > 
                0x8000'0000 - KernelTopGuard - KaslrReserve - MinHhdmSize)
            {
                NPL_LOG("Relocatable kernel image is too large, "
                    "aborting load.\r\n");

                return false;
            }

            NPL_LOG("Kernel is relocatable (align 0x%zx), KASLR is %s.\r\n",
                kernelAlign, KaslrReserve != 0 ? "on" : "off");
            SetKernelSlide(AlignBaseDown(RelocatableKernelTop - kernelImageSize));
        }
        else if (kernelBase < 0x8000'0000)
        {
            NPL_LOG("Kernel image has requested a bad load window, "
                "aborting load.\r\n");

            return false;
        }
        else
            SetKernelSlide(sl::AlignDown(kernelBase, PageSize));

        return true;
    }

    size_t GetMaxHhdmSize()
    {
        if (kernelRelocatable)
        {
            return sl::AlignDown(kernelBase, PageSize) + kernelSlide 
                - HhdmBase - KaslrReserve;
        }

        const size_t hardLimit = 0x8000'0000 - kernelImageSize;
        const size_t belowKernel = 
            sl::AlignDown(kernelBase + kernelSlide, PageSize) - HhdmBase;

        return sl::Min(hardLimit, belowKernel);
    }

    bool LoadKernel()
    {
        NPL_LOG("Loading kernel ...\r\n");
        RandomizeKernelSlide();

        sl::CNativePtr blob(KERNEL_BLOB_BEGIN);
        auto ehdr = blob.As<sl::Elf_Ehdr>();
        const size_t phdrCount = ehdr->e_phnum;
        auto phdrs = blob.Offset(ehdr->e_phoff).As<sl::Elf_Phdr>();

        kernelPhysBase = AllocPages(kernelImageSize / PageSize,
            MemoryType::KernelModules);
        if (kernelPhysBase == 0)
            Panic(PanicReason::LoadAllocFailure);
        NPL_LOG("Kernel physical base: 0x%tx\r\n", kernelPhysBase);

        sl::NativePtr slate = MapMemory(kernelTop - kernelBase,
            kernelBase + kernelSlide, kernelPhysBase);
        for (size_t i = 0; i < phdrCount; i++)
        {
            const sl::Elf_Phdr phdr = phdrs[i];
            if (phdr.p_type != sl::PT_LOAD || phdr.p_memsz == 0)
                continue;

            void* dest = slate.Offset(phdr.p_vaddr - kernelBase).ptr;
            sl::memcopy(blob.Offset(phdr.p_offset).ptr, dest, phdr.p_filesz);

            const size_t zeroes = phdr.p_memsz - phdr.p_filesz;
            if (zeroes != 0)
            {
                sl::memset(sl::NativePtr(dest).Offset(phdr.p_filesz).ptr, 0, 
                zeroes);
            }

            NPL_LOG("Segment %zu loaded at %p, 0x%x bytes, 0x%zx zeroes "
                "appended.\r\n", i, dest, phdr.p_filesz, zeroes);
        }
        
        return DoKernelRelocations();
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
