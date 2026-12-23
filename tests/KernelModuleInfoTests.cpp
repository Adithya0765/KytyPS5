#include "common/abi.h"
#include "common/emulatorConfig.h"
#include "common/logging/log.h"
#include "common/singleton.h"
#include "common/subsystems.h"
#include "common/threads.h"
#include "kernel/fileSystem.h"
#include "kernel/memory.h"
#include "kernel/pthread.h"
#include "libs/errno.h"
#include "loader/elf.h"
#include "loader/runtimeLinker.h"
#include "loader/symbolDatabase.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <gtest/gtest.h>

namespace Libs {
void InitLibKernel_1(Loader::SymbolDatabase* symbols);
} // namespace Libs

namespace {

using namespace Loader;

struct SegmentInfo {
	uint64_t address;
	uint32_t size;
	int32_t  prot;
};

struct ModuleInfo2 {
	uint64_t    st_size;
	char        name[256];
	SegmentInfo segments[4];
	uint32_t    segment_count;
	uint8_t     fingerprint[20];
};
static_assert(sizeof(ModuleInfo2) == 0x160);

struct Image {
	Elf64_Ehdr                ehdr;
	std::array<Elf64_Phdr, 8> phdrs;
	std::array<Elf64_Dyn, 4>  dyn;
	char                      strings[16];
};

constexpr Elf64_Ehdr MODULE_EHDR {
    .e_ident     = {0x7f, 'E', 'L', 'F', ELFCLASS64, ELFDATA2LSB, EV_CURRENT, ELFOSABI_FREEBSD, 2},
    .e_type      = ET_DYNAMIC,
    .e_machine   = EM_X86_64,
    .e_version   = EV_CURRENT,
    .e_phoff     = offsetof(Image, phdrs),
    .e_phentsize = sizeof(Elf64_Phdr),
    .e_phnum     = sizeof(Image::phdrs) / sizeof(Elf64_Phdr),
};

// Five mapped segments (X, RELRO R, RW, R, RW) and a SONAME that differs from the file name.
constexpr Image MODULE_IMAGE {
    .ehdr    = MODULE_EHDR,
    .phdrs   = {{
        {PT_LOAD, PF_X, 0, 0x0000, 0x0000, 0, 0x1ac, 0x4000},
        {PT_LOAD, PF_R, 0, 0x4000, 0x4000, 0, 0, 0x4000},
        {PT_OS_RELRO, PF_R, 0, 0x4000, 0x4000, 0, 0x83, 0x4000},
        {PT_DYNAMIC, PF_R, offsetof(Image, dyn), 0, 0, sizeof(Image::dyn), sizeof(Image::dyn), 8},
        {PT_OS_DYNLIBDATA, PF_R, offsetof(Image, strings), 0, 0, sizeof(Image::strings), 0, 8},
        {PT_LOAD, PF_R | PF_W, 0, 0x8000, 0x8000, 0, 0x338, 0x4000},
        {PT_LOAD, PF_R, 0, 0xc000, 0xc000, 0, 0x21, 0x4000},
        {PT_LOAD, PF_R | PF_W, 0, 0x10000, 0x10000, 0, 0x550, 0x4000},
    }},
    .dyn     = {{{DT_PLTREL, {DT_RELA}}, {DT_OS_STRTAB, {0}}, {DT_SONAME, {1}}, {DT_NULL, {0}}}},
    .strings = "\0libsoname.prx",
};

template <class T = Image>
Program* LoadModule(const char* name, const T& image = MODULE_IMAGE) {
	const auto path = std::filesystem::temp_directory_path() / name;
	std::ofstream(path, std::ios::binary)
	    .write(reinterpret_cast<const char*>(&image), sizeof(image));
	return Common::Singleton<RuntimeLinker>::Instance()->LoadProgram(path);
}

struct LinkImage {
	Elf64_Ehdr                ehdr;
	std::array<Elf64_Phdr, 3> phdrs;
	std::array<Elf64_Dyn, 10> dyn;
	Elf64_Sym                 sym;
	char                      strings[40];
};

constexpr uint64_t LINK_STRTAB = offsetof(LinkImage, strings) - offsetof(LinkImage, sym);

constexpr Elf64_Ehdr LINK_EHDR = [] {
	auto ehdr    = MODULE_EHDR;
	ehdr.e_phnum = sizeof(LinkImage::phdrs) / sizeof(Elf64_Phdr);
	return ehdr;
}();

constexpr std::array<Elf64_Phdr, 3> LINK_PHDRS {{
    {PT_LOAD, PF_X, 0, 0, 0, 0, 0x100, 0x4000},
    {PT_DYNAMIC, PF_R, offsetof(LinkImage, dyn), 0, 0, sizeof(LinkImage::dyn),
     sizeof(LinkImage::dyn), 8},
    {PT_OS_DYNLIBDATA, PF_R, offsetof(LinkImage, sym), 0, 0,
     sizeof(Elf64_Sym) + sizeof(LinkImage::strings), 0, 8},
}};

// Library and module entries: id in bits 48-63, name offset in bits 0-31.
constexpr uint64_t DynId(uint64_t id, uint64_t name) {
	return (id << 48u) | name;
}

// Exports kyty_libc_only (NID utWixLDEbrw) from library and module libc (id A) at offset 0x10.
constexpr LinkImage EXPORTER_IMAGE {
    .ehdr    = LINK_EHDR,
    .phdrs   = LINK_PHDRS,
    .dyn     = {{{DT_PLTREL, {DT_RELA}},
                 {DT_OS_STRTAB, {LINK_STRTAB}},
                 {DT_OS_SYMTAB, {0}},
                 {DT_OS_SYMTABSZ, {sizeof(Elf64_Sym)}},
                 {DT_OS_SYMENT, {sizeof(Elf64_Sym)}},
                 {DT_OS_MODULE_INFO, {DynId(0, 1)}},
                 {DT_OS_EXPORT_LIB, {DynId(0, 1)}},
                 {DT_NULL, {0}}}},
    .sym     = {.st_name = 6, .st_info = (STB_GLOBAL << 4u) | STT_FUNC, .st_value = 0x10},
    .strings = "\0libc\0utWixLDEbrw#A#A",
};

// Imports from library and module libSceLibcInternal (id B), libc (id C) and libSceRtc (id D).
constexpr LinkImage IMPORTER_IMAGE {
    .ehdr    = LINK_EHDR,
    .phdrs   = LINK_PHDRS,
    .dyn     = {{{DT_PLTREL, {DT_RELA}},
                 {DT_OS_STRTAB, {LINK_STRTAB}},
                 {DT_OS_NEEDED_MODULE, {DynId(1, 1)}},
                 {DT_OS_IMPORT_LIB, {DynId(1, 1)}},
                 {DT_OS_NEEDED_MODULE, {DynId(2, 20)}},
                 {DT_OS_IMPORT_LIB, {DynId(2, 20)}},
                 {DT_OS_NEEDED_MODULE, {DynId(3, 25)}},
                 {DT_OS_IMPORT_LIB, {DynId(3, 25)}},
                 {DT_NULL, {0}}}},
    .strings = "\0libSceLibcInternal\0libc\0libSceRtc",
};

TEST(KernelModuleInfo, ListsLoadedModulesInLoadOrderAndDescribesTheirMappedSegments) {
	SymbolDatabase symbols;
	Libs::InitLibKernel_1(&symbols);
	const auto* list_symbol = symbols.FindByNid("ZzzC3ZGVAkc", SymbolType::Func);
	const auto* info_symbol = symbols.FindByNid("QgsKEUfkqMA", SymbolType::Func);
	ASSERT_NE(list_symbol, nullptr);
	ASSERT_NE(info_symbol, nullptr);
	const auto get_module_list2 =
	    reinterpret_cast<int(KYTY_SYSV_ABI*)(int32_t*, uint64_t, uint64_t*)>(list_symbol->vaddr);
	const auto get_module_info2 =
	    reinterpret_cast<int(KYTY_SYSV_ABI*)(int32_t, ModuleInfo2*)>(info_symbol->vaddr);
	const auto* first  = LoadModule("kyty_module_info_first.prx");
	const auto* second = LoadModule("kyty_module_info_second.prx");

	std::array<int32_t, 3> handles {-1, -1, -1};
	uint64_t               count = 99;
	EXPECT_EQ(get_module_list2(handles.data(), 1, &count), Libs::LibKernel::KERNEL_ERROR_ENOMEM);
	EXPECT_EQ(handles[0], -1);
	EXPECT_EQ(count, 99u);
	EXPECT_EQ(get_module_list2(nullptr, 3, &count), Libs::LibKernel::KERNEL_ERROR_EFAULT);
	EXPECT_EQ(get_module_list2(handles.data(), 3, nullptr), Libs::LibKernel::KERNEL_ERROR_EFAULT);
	ASSERT_EQ(get_module_list2(handles.data(), 2, &count), 0);
	EXPECT_EQ(count, 2u);
	EXPECT_EQ(handles[0], first->unique_id);
	EXPECT_EQ(handles[1], second->unique_id);
	EXPECT_EQ(handles[2], -1);

	ModuleInfo2 info {};
	EXPECT_EQ(get_module_info2(second->unique_id, nullptr), Libs::LibKernel::KERNEL_ERROR_EFAULT);
	info.st_size = sizeof(info) - 1;
	EXPECT_EQ(get_module_info2(second->unique_id, &info), Libs::LibKernel::KERNEL_ERROR_EINVAL);
	info.st_size = sizeof(info) + 1;
	EXPECT_EQ(get_module_info2(second->unique_id, &info), Libs::LibKernel::KERNEL_ERROR_EINVAL);
	info.st_size = sizeof(info);
	EXPECT_EQ(get_module_info2(second->unique_id + 1, &info), Libs::LibKernel::KERNEL_ERROR_ESRCH);

	info.segment_count  = 77;
	info.fingerprint[0] = 0xcd;
	ASSERT_EQ(get_module_info2(second->unique_id, &info), 0);
	EXPECT_EQ(info.st_size, sizeof(info));
	EXPECT_STREQ(second->dynamic_info->so_name, "libsoname.prx");
	EXPECT_STREQ(info.name, "kyty_module_info_second.prx");
	ASSERT_EQ(info.segment_count, 4u);
	const std::array<SegmentInfo, 4> expected {{
	    {second->base_vaddr + 0x0000, 0x1ac, 4},
	    {second->base_vaddr + 0x4000, 0x83, 1},
	    {second->base_vaddr + 0x8000, 0x338, 3},
	    {second->base_vaddr + 0xc000, 0x21, 1},
	}};
	for (size_t i = 0; i < expected.size(); i++) {
		EXPECT_EQ(info.segments[i].address, expected[i].address) << i;
		EXPECT_EQ(info.segments[i].size, expected[i].size) << i;
		EXPECT_EQ(info.segments[i].prot, expected[i].prot) << i;
	}
	EXPECT_EQ(info.fingerprint[0], 0);
}

TEST(RuntimeLinker, BindsImportsByNidLibraryAndModuleName) {
	auto* rt = Common::Singleton<RuntimeLinker>::Instance();
	rt->Symbols()->Add({"TstHleLibc", "libc", "libc", SymbolType::Func}, 0x1000);
	rt->Symbols()->Add({"TstHleIntern", "LibcInternal", "LibcInternal", SymbolType::Func}, 0x2000);
	rt->Symbols()->Add({"TstHleIntern", "libc", "libc", SymbolType::Func}, 0x3000);
	const auto* exporter = LoadModule("kyty_resolve_exporter.prx", EXPORTER_IMAGE);
	auto*       importer = LoadModule("kyty_resolve_importer.prx", IMPORTER_IMAGE);
	const auto  resolve  = [&](const char* name) {
		SymbolRecord record {};
		bool         bind_self = true;
		rt->Resolve(name, SymbolType::Func, importer, &record, &bind_self);
		EXPECT_FALSE(bind_self) << name;
		return record;
	};

	EXPECT_EQ(resolve("TstHleIntern#B#B").vaddr, 0x2000u);
	EXPECT_EQ(resolve("TstHleLibc#C#C").vaddr, 0x1000u);
	EXPECT_EQ(resolve("utWixLDEbrw#C#C").vaddr, exporter->base_vaddr + 0x10);

	// A LibcInternal import without a LibcInternal provider binds to libc's.
	EXPECT_EQ(resolve("TstHleLibc#B#B").vaddr, 0x1000u);

	// Any other library binds by its own name only.
	const auto hle = resolve("TstHleLibc#D#D");
	EXPECT_EQ(hle.vaddr, 0u);
	EXPECT_EQ(hle.name, "TstHleLibc[Rtc][Rtc][Func]");

	// dlsym looks a module's exports up by the NID of the symbol name.
	SymbolDatabase kernel;
	Libs::InitLibKernel_1(&kernel);
	const auto* dlsym_symbol = kernel.FindByNid("LwG8g3niqwA", SymbolType::Func);
	ASSERT_NE(dlsym_symbol, nullptr);
	const auto dlsym =
	    reinterpret_cast<int(KYTY_SYSV_ABI*)(int32_t, const char*, void**)>(dlsym_symbol->vaddr);
	void* address = nullptr;
	EXPECT_EQ(dlsym(exporter->unique_id, "kyty_libc_only", &address), 0);
	EXPECT_EQ(address, reinterpret_cast<void*>(exporter->base_vaddr + 0x10));
	EXPECT_NE(dlsym(exporter->unique_id, "utWixLDEbrw", &address), 0);
	EXPECT_EQ(address, nullptr);
}

struct CodeImage {
	Elf64_Ehdr                ehdr;
	std::array<Elf64_Phdr, 4> phdrs;
	std::array<Elf64_Dyn, 14> dyn;
	Elf64_Sym                 sym;
	Elf64_Rela                rela;
	char                      strings[24];
	std::array<uint8_t, 21>   code;
};

constexpr uint64_t CODE_GOT      = 0x4000;
constexpr uint64_t CODE_RESULT   = CODE_GOT + 8;
constexpr int32_t  LIBC_RETURNED = 42;

// A main executable that stores the result of libc's __cxa_guard_acquire at CODE_RESULT, or the
// libc.prx that exports the function.
constexpr CodeImage MakeCodeImage(bool libc) {
	constexpr uint64_t code   = offsetof(CodeImage, code);
	constexpr auto     os_ptr = [](uint64_t offset) { return offset - offsetof(CodeImage, sym); };
	constexpr auto     call   = static_cast<uint8_t>(CODE_GOT - (code + 10));
	constexpr auto     call_h = static_cast<uint8_t>((CODE_GOT - (code + 10)) >> 8u);
	constexpr auto     save   = static_cast<uint8_t>(CODE_RESULT - (code + 16));
	constexpr auto     save_h = static_cast<uint8_t>((CODE_RESULT - (code + 16)) >> 8u);

	CodeImage image {
	    .ehdr    = MODULE_EHDR,
	    .phdrs   = {{
	        {PT_LOAD, PF_X, 0, 0, 0, sizeof(CodeImage), sizeof(CodeImage), 0x4000},
	        {PT_DYNAMIC, PF_R, offsetof(CodeImage, dyn), 0, 0, sizeof(CodeImage::dyn),
	         sizeof(CodeImage::dyn), 8},
	        {PT_OS_DYNLIBDATA, PF_R, offsetof(CodeImage, sym), 0, 0, code - offsetof(CodeImage, sym),
	         0, 8},
	        {PT_LOAD, PF_R | PF_W, 0, CODE_GOT, CODE_GOT, 0, 0x10, 0x4000},
	    }},
	    .dyn     = {{{DT_OS_PLTREL, {DT_RELA}},
	                 {DT_OS_STRTAB, {os_ptr(offsetof(CodeImage, strings))}},
	                 {DT_OS_SYMTAB, {0}},
	                 {DT_OS_SYMTABSZ, {sizeof(Elf64_Sym)}},
	                 {DT_OS_SYMENT, {sizeof(Elf64_Sym)}},
	                 {DT_OS_RELA, {os_ptr(offsetof(CodeImage, rela))}},
	                 {DT_OS_RELASZ, {0}},
	                 {DT_OS_RELAENT, {sizeof(Elf64_Rela)}},
	                 {DT_OS_JMPREL, {os_ptr(offsetof(CodeImage, rela))}},
	                 {DT_OS_PLTRELSZ, {libc ? 0 : sizeof(Elf64_Rela)}},
	                 {libc ? DT_OS_MODULE_INFO : DT_OS_NEEDED_MODULE, {DynId(0, 1)}},
	                 {libc ? DT_OS_EXPORT_LIB : DT_OS_IMPORT_LIB, {DynId(0, 1)}},
	                 {DT_NULL, {0}}}},
	    .sym     = {.st_name  = 6,
	                .st_info  = (STB_GLOBAL << 4u) | STT_FUNC,
	                .st_value = libc ? code : 0},
	    .rela    = {.r_offset = CODE_GOT, .r_info = R_X86_64_JUMP_SLOT},
	    .strings = "\0libc\0" "3GPpjQdAMTw#A#A",
	};
	image.ehdr.e_phnum = sizeof(CodeImage::phdrs) / sizeof(Elf64_Phdr);
	if (libc) {
		image.code = {0xb8, LIBC_RETURNED, 0, 0, 0, // mov eax, LIBC_RETURNED
		              0xc3};                        // ret
	} else {
		image.ehdr.e_type  = ET_DYNEXEC;
		image.ehdr.e_entry = code;
		image.code         = {0x48, 0x83, 0xec, 0x08,           // sub rsp, 8
		                      0xff, 0x15, call, call_h, 0,  0,  // call [CODE_GOT]
		                      0x89, 0x05, save, save_h, 0,  0,  // mov [CODE_RESULT], eax
		                      0x48, 0x83, 0xc4, 0x08,           // add rsp, 8
		                      0xc3};                            // ret
	}
	return image;
}

// Runs the executable from a game directory with or without sce_module/libc.prx, then exits with
// the value its libc call returned.
[[noreturn]] void RunGame(bool with_libc) {
	Common::Subsystems subsystems;
	subsystems.Initialize<Libs::LibKernel::PthreadLifecycle>();
	subsystems.Initialize<Libs::LibKernel::FileSystem::Lifecycle>();

	const auto dir  = std::filesystem::temp_directory_path() / "kyty_libc_game";
	const auto libc = dir / "sce_module" / "libc.prx";
	std::filesystem::create_directories(libc.parent_path());
	std::filesystem::remove(libc);
	if (with_libc) {
		constexpr auto image = MakeCodeImage(true);
		std::ofstream(libc, std::ios::binary)
		    .write(reinterpret_cast<const char*>(&image), sizeof(image));
	}
	Libs::LibKernel::FileSystem::Mount(dir, "/app0");

	const auto* game = LoadModule("kyty_libc_game/eboot.bin", MakeCodeImage(false));
	Common::Singleton<RuntimeLinker>::Instance()->Execute({});
	std::_Exit(*reinterpret_cast<const int32_t*>(game->base_vaddr + CODE_RESULT));
}

TEST(RuntimeLinkerDeathTest, NamesTheMissingLibcWhenTheGameCallsIt) {
	testing::GTEST_FLAG(death_test_style) = "threadsafe";
#if KYTY_PLATFORM == KYTY_PLATFORM_WINDOWS
	constexpr int FATAL_EXIT_STATUS = 321;
#else
	constexpr int FATAL_EXIT_STATUS = 321 & 0xff;
#endif
	EXPECT_EXIT(RunGame(true), testing::ExitedWithCode(LIBC_RETURNED), "");
	EXPECT_EXIT(RunGame(false), testing::ExitedWithCode(FATAL_EXIT_STATUS), "");
}

} // namespace

int main(int argc, char** argv) {
	Common::InitializeThreads();
	Common::Subsystems subsystems;
	subsystems.Initialize<Config::Lifecycle>();
	subsystems.Initialize<Log::Lifecycle>();
	subsystems.Initialize<Libs::LibKernel::Memory::Lifecycle>();
	testing::InitGoogleTest(&argc, argv);
	const int result = RUN_ALL_TESTS();
	subsystems.Destroy();
	return result;
}
