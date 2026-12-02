#include "FridaSnapshotStamp.h"
#include "llvm/ADT/SmallString.h"
#include "llvm/ADT/StringRef.h"
#include "llvm/Support/FileSystem.h"
#include "llvm/Support/MemoryBuffer.h"
#include "llvm/Support/raw_ostream.h"
#include <algorithm>
#include <cstdint>
#include <cstring>
#include <limits>
#include <string>
#include <vector>

using namespace llvm;

namespace {
constexpr uint32_t Magic = 0x4e444b46u;
constexpr uint32_t Version = 1;
constexpr uint64_t RecordSize = 16;
constexpr uint64_t FunctionBytes = 64;
constexpr uint16_t ET_EXEC = 2;
constexpr uint16_t ET_DYN = 3;
constexpr uint16_t EM_X86_64 = 62;
constexpr uint16_t EM_AARCH64 = 183;
constexpr uint32_t PT_LOAD = 1;
constexpr uint32_t PF_X = 1;
constexpr uint32_t PF_W = 2;
constexpr uint32_t SHF_WRITE = 1;
constexpr uint32_t SHF_ALLOC = 2;
constexpr uint32_t SHT_SYMTAB = 2;
constexpr uint32_t SHT_RELA = 4;
constexpr uint32_t SHT_REL = 9;
constexpr uint32_t SHT_DYNSYM = 11;
constexpr uint32_t SHT_RELR = 19;
constexpr uint32_t SHT_ANDROID_REL = 0x60000001;
constexpr uint32_t SHT_ANDROID_RELA = 0x60000002;
constexpr unsigned STT_FUNC = 2;

struct Section {
  uint32_t Name;
  uint32_t Type;
  uint64_t Flags;
  uint64_t Address;
  uint64_t Offset;
  uint64_t Size;
  uint32_t Link;
  uint32_t Info;
  uint64_t EntrySize;
};
struct Segment {
  uint32_t Type;
  uint32_t Flags;
  uint64_t Offset;
  uint64_t Address;
  uint64_t FileSize;
};

bool range(uint64_t Offset, uint64_t Size, uint64_t Limit) {
  return Offset <= Limit && Size <= Limit - Offset;
}
uint16_t u16(const uint8_t *P) { return uint16_t(P[0]) | uint16_t(P[1]) << 8; }
uint32_t u32(const uint8_t *P) {
  return uint32_t(P[0]) | uint32_t(P[1]) << 8 | uint32_t(P[2]) << 16 |
         uint32_t(P[3]) << 24;
}
uint64_t u64(const uint8_t *P) {
  return uint64_t(u32(P)) | uint64_t(u32(P + 4)) << 32;
}
void put32(std::vector<uint8_t> &B, uint64_t O, uint32_t V) {
  for (unsigned I = 0; I != 4; ++I) B[O + I] = uint8_t(V >> (I * 8));
}
uint32_t crc32(const uint8_t *P, size_t N) {
  uint32_t C = 0xffffffffu;
  for (size_t I = 0; I != N; ++I) {
    C ^= P[I];
    for (unsigned Bit = 0; Bit != 8; ++Bit)
      C = (C >> 1) ^ (0xedb88320u & (0u - (C & 1u)));
  }
  return C ^ 0xffffffffu;
}
bool fail(std::string &Error, const Twine &Message) {
  Error = Message.str();
  return false;
}

bool parseSections(const std::vector<uint8_t> &B, uint64_t &SectionOffset,
                   uint16_t &SectionCount, uint16_t &StringIndex,
                   uint64_t &ProgramOffset, uint16_t &ProgramCount,
                   uint16_t &ProgramEntrySize, uint16_t &SectionEntrySize,
                   std::string &Error) {
  if (B.size() < 64 || B[0] != 0x7f || B[1] != 'E' || B[2] != 'L' || B[3] != 'F')
    return fail(Error, "output is not an ELF image");
  if (B[4] != 2 || B[5] != 1 || B[6] != 1)
    return fail(Error, "Frida snapshot stamping requires ELF64 little-endian");
  if (u16(B.data() + 16) != ET_DYN && u16(B.data() + 16) != ET_EXEC)
    return fail(Error, "snapshot stamping requires a final ET_DYN or ET_EXEC image");
  const uint16_t Machine = u16(B.data() + 18);
  if (Machine != EM_AARCH64 && Machine != EM_X86_64)
    return fail(Error, "snapshot stamping supports only AArch64 and x86_64 ELF");
  ProgramOffset = u64(B.data() + 32);
  SectionOffset = u64(B.data() + 40);
  ProgramEntrySize = u16(B.data() + 54);
  ProgramCount = u16(B.data() + 56);
  SectionEntrySize = u16(B.data() + 58);
  SectionCount = u16(B.data() + 60);
  StringIndex = u16(B.data() + 62);
  if (ProgramEntrySize < 56 || SectionEntrySize < 64 || !ProgramCount || !SectionCount)
    return fail(Error, "ELF is missing ordinary 64-bit program/section tables");
  if (!range(ProgramOffset, uint64_t(ProgramEntrySize) * ProgramCount, B.size()) ||
      !range(SectionOffset, uint64_t(SectionEntrySize) * SectionCount, B.size()) ||
      StringIndex >= SectionCount)
    return fail(Error, "ELF table bounds are invalid");
  return true;
}

Section getSection(const uint8_t *P) {
  return {u32(P), u32(P + 4), u64(P + 8), u64(P + 16), u64(P + 24),
          u64(P + 32), u32(P + 40), u32(P + 44), u64(P + 56)};
}

bool containsFunction(const std::vector<uint8_t> &B, const std::vector<Section> &Sections,
                      uint64_t Address, uint64_t &Size) {
  for (const Section &S : Sections) {
    if ((S.Type != SHT_SYMTAB && S.Type != SHT_DYNSYM) || S.EntrySize < 24 ||
        S.Link >= Sections.size() || !range(S.Offset, S.Size, B.size()))
      continue;
    const Section &Names = Sections[S.Link];
    if (!range(Names.Offset, Names.Size, B.size()))
      continue;
    for (uint64_t O = 0; O + S.EntrySize <= S.Size; O += S.EntrySize) {
      const uint8_t *Sym = B.data() + S.Offset + O;
      if ((Sym[4] & 0xf) != STT_FUNC || u64(Sym + 8) != Address)
        continue;
      const uint64_t NameOffset = u32(Sym);
      const uint64_t N = u64(Sym + 16);
      if (NameOffset >= Names.Size || !range(NameOffset, 1, Names.Size) || N < FunctionBytes)
        continue;
      const uint8_t *Name = B.data() + Names.Offset + NameOffset;
      if (!std::memchr(Name, 0, Names.Size - NameOffset))
        continue;
      Size = N;
      return true;
    }
  }
  return false;
}

bool executableFileOffset(const std::vector<uint8_t> &B, uint64_t ProgramOffset,
                          uint16_t ProgramEntrySize, uint16_t ProgramCount,
                          uint64_t Address, uint64_t &FileOffset) {
  bool Found = false;
  for (uint16_t I = 0; I != ProgramCount; ++I) {
    const uint8_t *P = B.data() + ProgramOffset + uint64_t(I) * ProgramEntrySize;
    if (u32(P) != PT_LOAD || !(u32(P + 4) & PF_X))
      continue;
    uint64_t Offset = u64(P + 8), VAddr = u64(P + 16), FileSize = u64(P + 32);
    if (!range(Offset, FileSize, B.size()) || Address < VAddr)
      continue;
    uint64_t Delta = Address - VAddr;
    if (Delta > FileSize || FunctionBytes > FileSize - Delta ||
        !range(Offset + Delta, FunctionBytes, B.size()))
      continue;
    if (Found)
      return false;
    FileOffset = Offset + Delta;
    Found = true;
  }
  return Found;
}

bool writableFileRange(const std::vector<uint8_t> &B, uint64_t ProgramOffset,
                       uint16_t ProgramEntrySize, uint16_t ProgramCount,
                       uint64_t Address, uint64_t FileOffset, uint64_t Size) {
  bool Found = false;
  for (uint16_t I = 0; I != ProgramCount; ++I) {
    const uint8_t *P = B.data() + ProgramOffset + uint64_t(I) * ProgramEntrySize;
    uint32_t Flags = u32(P + 4);
    if (u32(P) != PT_LOAD || !(Flags & PF_W) || (Flags & PF_X))
      continue;
    uint64_t Offset = u64(P + 8), VAddr = u64(P + 16), FileSize = u64(P + 32);
    if (!range(Offset, FileSize, B.size()) || Address < VAddr)
      continue;
    uint64_t Delta = Address - VAddr;
    if (Delta > FileSize || Size > FileSize - Delta ||
        Offset + Delta != FileOffset || !range(FileOffset, Size, B.size()))
      continue;
    if (Found)
      return false;
    Found = true;
  }
  return Found;
}

bool readSLEB(const std::vector<uint8_t> &B, uint64_t End, uint64_t &Cursor,
              int64_t &Value) {
  uint64_t Raw = 0;
  unsigned Shift = 0;
  uint8_t Byte = 0;
  for (unsigned I = 0; I != 10; ++I) {
    if (Cursor >= End)
      return false;
    Byte = B[Cursor++];
    uint8_t Payload = Byte & 0x7f;
    if (Shift == 63 && Payload != 0 && Payload != 0x7f)
      return false;
    if (Shift < 64)
      Raw |= uint64_t(Payload) << Shift;
    Shift += 7;
    if (!(Byte & 0x80)) {
      if (Shift < 64 && (Byte & 0x40))
        Raw |= UINT64_MAX << Shift;
      std::memcpy(&Value, &Raw, sizeof(Value));
      return true;
    }
  }
  return false;
}

bool addSigned(int64_t Left, int64_t Right, int64_t &Result) {
  if ((Right > 0 && Left > INT64_MAX - Right) ||
      (Right < 0 && Left < INT64_MIN - Right))
    return false;
  Result = Left + Right;
  return true;
}

template <typename Callback>
bool forEachAndroidRelocation(const std::vector<uint8_t> &B, const Section &S,
                              bool HasAddend, Callback Visit,
                              std::string &Error) {
  if (!range(S.Offset, S.Size, B.size()) || S.Size < 4 ||
      std::memcmp(B.data() + S.Offset, "APS2", 4) != 0)
    return fail(Error, "invalid Android packed relocation stream");
  uint64_t Cursor = S.Offset + 4, End = S.Offset + S.Size;
  int64_t Count, Offset;
  if (!readSLEB(B, End, Cursor, Count) || !readSLEB(B, End, Cursor, Offset) ||
      Count < 0 || Count > 10000000 || Offset < 0)
    return fail(Error, "invalid Android packed relocation header");
  int64_t Seen = 0, CurrentAddend = 0;
  while (Seen < Count) {
    int64_t GroupSize, GroupFlags;
    if (!readSLEB(B, End, Cursor, GroupSize) ||
        !readSLEB(B, End, Cursor, GroupFlags) || GroupSize <= 0 ||
        GroupSize > Count - Seen || GroupFlags < 0 || (GroupFlags & ~15))
      return fail(Error, "invalid Android packed relocation group");
    const bool GroupedOffset = GroupFlags & 2;
    const bool GroupedInfo = GroupFlags & 1;
    const bool GroupedAddend = GroupFlags & 4;
    const bool HasGroupAddend = GroupFlags & 8;
    if ((GroupedAddend && !HasGroupAddend) ||
        (HasGroupAddend && !HasAddend))
      return fail(Error, "invalid Android packed relocation addend flags");
    int64_t GroupOffsetDelta = 0, GroupInfo = 0, GroupAddendDelta = 0;
    if ((GroupedOffset && !readSLEB(B, End, Cursor, GroupOffsetDelta)) ||
        (GroupedInfo && !readSLEB(B, End, Cursor, GroupInfo)) ||
        (GroupedAddend && !readSLEB(B, End, Cursor, GroupAddendDelta)))
      return fail(Error, "truncated Android packed relocation group");
    for (int64_t I = 0; I != GroupSize; ++I) {
      int64_t OffsetDelta = GroupOffsetDelta, Info = GroupInfo;
      int64_t AddendDelta = GroupAddendDelta;
      if ((!GroupedOffset && !readSLEB(B, End, Cursor, OffsetDelta)) ||
          (!GroupedInfo && !readSLEB(B, End, Cursor, Info)) ||
          (HasGroupAddend && !GroupedAddend &&
           !readSLEB(B, End, Cursor, AddendDelta)) || OffsetDelta < 0 ||
          Info < 0)
        return fail(Error, "truncated or invalid Android packed relocation");
      if (OffsetDelta > INT64_MAX - Offset)
        return fail(Error, "Android packed relocation offset overflow");
      Offset += OffsetDelta;
      if (HasGroupAddend) {
        if (!addSigned(CurrentAddend, AddendDelta, CurrentAddend))
          return fail(Error, "Android packed relocation addend overflow");
      } else {
        CurrentAddend = 0;
      }
      uint64_t Addend = uint64_t(CurrentAddend);
      if (!Visit(uint64_t(Offset), uint64_t(Info), Addend, HasGroupAddend))
        return false;
      ++Seen;
    }
  }
  if (Cursor != End)
    return fail(Error, "trailing data in Android packed relocation stream");
  return true;
}

bool relativeRelocationAddress(const std::vector<uint8_t> &B,
                               const std::vector<Section> &Sections,
                               uint64_t SlotAddress, uint64_t SlotOffset,
                               uint16_t Machine, uint64_t &Address,
                               std::string &Error) {
  const uint32_t RelativeType = Machine == EM_AARCH64 ? 1027 : 8;
  bool Found = false;
  auto Visit = [&](uint64_t Target, uint64_t Info, uint64_t Addend,
                   bool HasAddend) {
    if (Target != SlotAddress)
      return true;
    if ((Info >> 32) != 0 || uint32_t(Info) != RelativeType || Found) {
      fail(Error, "snapshot pointer has an unsupported or duplicate relocation");
      return false;
    }
    Address = HasAddend ? Addend : u64(B.data() + SlotOffset);
    Found = true;
    return true;
  };
  for (const Section &S : Sections) {
    if (S.Info != 0 || !(S.Flags & SHF_ALLOC) || S.Size == 0)
      continue;
    if (S.Type == SHT_RELA) {
      if (S.EntrySize < 24 || S.Size % S.EntrySize ||
          !range(S.Offset, S.Size, B.size()))
        return fail(Error, "invalid dynamic RELA table while resolving snapshot pointers");
      for (uint64_t O = 0; O < S.Size; O += S.EntrySize) {
        const uint8_t *R = B.data() + S.Offset + O;
        uint64_t RawAddend = u64(R + 16);
        if (!Visit(u64(R), u64(R + 8), RawAddend, true))
          return false;
      }
    } else if (S.Type == SHT_REL) {
      if (S.EntrySize < 16 || S.Size % S.EntrySize ||
          !range(S.Offset, S.Size, B.size()))
        return fail(Error, "invalid dynamic REL table while resolving snapshot pointers");
      for (uint64_t O = 0; O < S.Size; O += S.EntrySize) {
        const uint8_t *R = B.data() + S.Offset + O;
        if (!Visit(u64(R), u64(R + 8), 0, false))
          return false;
      }
    } else if (S.Type == SHT_ANDROID_RELA || S.Type == SHT_ANDROID_REL) {
      if (!forEachAndroidRelocation(B, S, S.Type == SHT_ANDROID_RELA,
                                    Visit, Error))
        return false;
    } else if (S.Type == SHT_RELR) {
      if (S.EntrySize != 8 || S.Size % 8 || !range(S.Offset, S.Size, B.size()))
        return fail(Error, "invalid dynamic RELR table while resolving snapshot pointers");
      uint64_t Next = 0;
      bool HaveBase = false;
      for (uint64_t O = 0; O < S.Size; O += 8) {
        uint64_t Entry = u64(B.data() + S.Offset + O);
        if (!(Entry & 1)) {
          if ((Entry & 7) || Entry > UINT64_MAX - 8)
            return fail(Error, "invalid RELR base relocation");
          if (!Visit(Entry, RelativeType, 0, false))
            return false;
          Next = Entry + 8;
          HaveBase = true;
        } else {
          if (!HaveBase)
            return fail(Error, "RELR bitmap appears before a base relocation");
          for (unsigned Bit = 1; Bit != 64; ++Bit) {
            if (!((Entry >> Bit) & 1))
              continue;
            uint64_t Delta = uint64_t(Bit - 1) * 8;
            if (Next > UINT64_MAX - Delta)
              return fail(Error, "RELR relocation address overflow");
            if (!Visit(Next + Delta, RelativeType, 0, false))
              return false;
          }
          if (Next > UINT64_MAX - 63 * 8)
            return fail(Error, "RELR relocation address overflow");
          Next += 63 * 8;
        }
      }
    }
  }
  return true;
}

bool hasDynamicTextRelocation(const std::vector<uint8_t> &B,
                              const std::vector<Section> &Sections,
                              uint64_t Address, std::string &Error) {
  auto Overlaps = [&](uint64_t Target) {
    return (Target >= Address && Target - Address < FunctionBytes) ||
           (Target < Address && Address - Target < 8);
  };
  auto Visit = [&](uint64_t Target, uint64_t, uint64_t, bool) {
    return !Overlaps(Target);
  };
  for (const Section &S : Sections) {
    if (S.Info != 0 || !(S.Flags & SHF_ALLOC) || S.Size == 0)
      continue;
    if (S.Type == SHT_RELA || S.Type == SHT_REL) {
      uint64_t Minimum = S.Type == SHT_RELA ? 24 : 16;
      if (S.EntrySize < Minimum || S.Size % S.EntrySize ||
          !range(S.Offset, S.Size, B.size())) {
        Error = "invalid dynamic relocation table while checking sensitive code";
        return true;
      }
      for (uint64_t O = 0; O < S.Size; O += S.EntrySize)
        if (Overlaps(u64(B.data() + S.Offset + O)))
          return true;
    } else if (S.Type == SHT_ANDROID_RELA || S.Type == SHT_ANDROID_REL) {
      if (!forEachAndroidRelocation(B, S, S.Type == SHT_ANDROID_RELA,
                                    Visit, Error))
        return true;
    } else if (S.Type == SHT_RELR) {
      if (S.EntrySize != 8 || S.Size % 8 || !range(S.Offset, S.Size, B.size())) {
        Error = "invalid dynamic RELR table while checking sensitive code";
        return true;
      }
      uint64_t Next = 0;
      bool HaveBase = false;
      for (uint64_t O = 0; O < S.Size; O += 8) {
        uint64_t Entry = u64(B.data() + S.Offset + O);
        if (!(Entry & 1)) {
          if ((Entry & 7) || Entry > UINT64_MAX - 8) {
            Error = "invalid RELR base relocation";
            return true;
          }
          if (Overlaps(Entry)) return true;
          Next = Entry + 8;
          HaveBase = true;
        } else {
          if (!HaveBase) {
            Error = "RELR bitmap appears before a base relocation";
            return true;
          }
          for (unsigned Bit = 1; Bit != 64; ++Bit) {
            if (!((Entry >> Bit) & 1)) continue;
            uint64_t Delta = uint64_t(Bit - 1) * 8;
            if (Next > UINT64_MAX - Delta) {
              Error = "RELR relocation address overflow";
              return true;
            }
            if (Overlaps(Next + Delta)) return true;
          }
          if (Next > UINT64_MAX - 63 * 8) {
            Error = "RELR relocation address overflow";
            return true;
          }
          Next += 63 * 8;
        }
      }
    }
  }
  return false;
}

bool writeAtomically(StringRef Path, const std::vector<uint8_t> &B, std::string &Error) {
  sys::fs::file_status Status;
  if (std::error_code EC = sys::fs::status(Path, Status))
    return fail(Error, Twine("cannot stat output before stamping: ") + EC.message());
  SmallString<256> Temp;
  int FD = -1;
  if (std::error_code EC = sys::fs::createUniqueFile(Path + ".ndkp-frida-%%%%%%", FD, Temp))
    return fail(Error, Twine("cannot create temporary stamped ELF: ") + EC.message());
  raw_fd_ostream OS(FD, true);
  OS.write(reinterpret_cast<const char *>(B.data()), B.size());
  OS.close();
  if (OS.has_error()) {
    std::string Message = OS.error().message();
    sys::fs::remove(Temp);
    return fail(Error, Twine("cannot write stamped ELF: ") + Message);
  }
  if (std::error_code EC = sys::fs::setPermissions(Temp, Status.permissions())) {
    sys::fs::remove(Temp);
    return fail(Error, Twine("cannot preserve ELF permissions: ") + EC.message());
  }
  if (std::error_code EC = sys::fs::rename(Temp, Path)) {
    sys::fs::remove(Temp);
    return fail(Error, Twine("cannot replace ELF with stamped image: ") + EC.message());
  }
  return true;
}
} // namespace

bool clang::driver::stampFridaSnapshot(StringRef Path, bool Required,
                                        std::string &Error) {
  Error.clear();
  auto Buffer = MemoryBuffer::getFile(Path, /*IsText=*/false, /*RequiresNullTerminator=*/false);
  if (!Buffer) {
    if (!Required) return true;
    return fail(Error, Twine("cannot read final ELF: ") + Buffer.getError().message());
  }
  StringRef Bytes = (*Buffer)->getBuffer();
  std::vector<uint8_t> Data(Bytes.bytes_begin(), Bytes.bytes_end());
  if (Data.size() < 4 || Data[0] != 0x7f || Data[1] != 'E' || Data[2] != 'L' || Data[3] != 'F') {
    if (!Required) return true;
    return fail(Error, "Frida detection was enabled but the linker output is not ELF");
  }
  uint64_t SectionOffset, ProgramOffset;
  uint16_t SectionCount, StringIndex, ProgramCount, ProgramEntrySize, SectionEntrySize;
  if (!parseSections(Data, SectionOffset, SectionCount, StringIndex, ProgramOffset,
                     ProgramCount, ProgramEntrySize, SectionEntrySize, Error))
    return false;
  std::vector<Section> Sections;
  Sections.reserve(SectionCount);
  for (uint16_t I = 0; I != SectionCount; ++I)
    Sections.push_back(getSection(Data.data() + SectionOffset + uint64_t(I) * SectionEntrySize));
  const Section &Names = Sections[StringIndex];
  if (!range(Names.Offset, Names.Size, Data.size()))
    return fail(Error, "ELF section-name table is out of bounds");
  const Section *Snapshot = nullptr;
  for (const Section &S : Sections) {
    if (S.Name >= Names.Size) continue;
    const char *Name = reinterpret_cast<const char *>(Data.data() + Names.Offset + S.Name);
    size_t Remain = Names.Size - S.Name;
    const char *End = static_cast<const char *>(std::memchr(Name, 0, Remain));
    if (!End) return fail(Error, "ELF has an unterminated section name");
    if (StringRef(Name, End - Name) == ".ndkp.frida.snapshot") {
      Snapshot = &S;
      break;
    }
  }
  if (!Snapshot) {
    if (!Required) return true;
    return fail(Error, "Frida detection has no post-link snapshot table; select at least three ndkp.frida-sensitive functions");
  }
  if (Snapshot->Type != 1 || (Snapshot->Flags & (SHF_ALLOC | SHF_WRITE)) != (SHF_ALLOC | SHF_WRITE) ||
      !range(Snapshot->Offset, Snapshot->Size, Data.size()) ||
      !writableFileRange(Data, ProgramOffset, ProgramEntrySize, ProgramCount,
                         Snapshot->Address, Snapshot->Offset, Snapshot->Size))
    return fail(Error, "snapshot table must be file-backed in a writable, non-executable PT_LOAD segment");

  unsigned TotalRecords = 0;
  std::vector<uint64_t> SensitiveEntries;
  bool FoundTable = false;
  for (uint64_t O = 0; O + 16 <= Snapshot->Size; ++O) {
    uint64_t At = Snapshot->Offset + O;
    if (u32(Data.data() + At) != Magic) continue;
    if (u32(Data.data() + At + 4) != Version)
      return fail(Error, "unsupported Frida snapshot table version");
    uint32_t Count = u32(Data.data() + At + 8);
    if (!Count || Count > 4096 || !range(O + 16, uint64_t(Count) * RecordSize, Snapshot->Size))
      return fail(Error, "malformed Frida snapshot record count");
    FoundTable = true;
    TotalRecords += Count;
    if (TotalRecords > 4096)
      return fail(Error, "too many Frida snapshot records in one ELF");
    for (uint32_t I = 0; I != Count; ++I) {
      uint64_t Record = At + 16 + uint64_t(I) * RecordSize;
      uint64_t Address = u64(Data.data() + Record);
      uint64_t SlotAddress = Snapshot->Address + O + 16 + uint64_t(I) * RecordSize;
      uint64_t SlotOffset = Record;
      if (!relativeRelocationAddress(Data, Sections, SlotAddress, SlotOffset,
                                     u16(Data.data() + 18), Address, Error))
        return false;
      uint32_t OldCRC = u32(Data.data() + Record + 8);
      uint32_t Ready = u32(Data.data() + Record + 12);
      if (!Address || Ready != 0 || OldCRC != 0)
        return fail(Error, "snapshot table is already stamped or contains invalid initial data");
      if (std::find(SensitiveEntries.begin(), SensitiveEntries.end(), Address) !=
          SensitiveEntries.end())
        return fail(Error, "sensitive entrypoints are not unique after linking");
      SensitiveEntries.push_back(Address);
      uint64_t SymbolSize, CodeOffset;
      if (!containsFunction(Data, Sections, Address, SymbolSize) || SymbolSize < FunctionBytes)
        return fail(Error, "sensitive entry is missing from the final ELF symbol table or shorter than 64 bytes; do not link with --strip-all");
      if (!executableFileOffset(Data, ProgramOffset, ProgramEntrySize, ProgramCount,
                                Address, CodeOffset))
        return fail(Error, "sensitive entry does not map to 64 file-backed executable bytes");
      if (hasDynamicTextRelocation(Data, Sections, Address, Error)) {
        if (!Error.empty()) return false;
        return fail(Error, "a dynamic relocation overlaps the sensitive function's first 64 bytes");
      }
      put32(Data, Record + 8, crc32(Data.data() + CodeOffset, FunctionBytes));
      put32(Data, Record + 12, 1);
    }
    O += 16 + uint64_t(Count) * RecordSize - 1;
  }
  if (!FoundTable) {
    if (!Required) return true;
    return fail(Error, "snapshot section contains no valid table");
  }
  if (SensitiveEntries.size() < 3)
    return fail(Error, Twine("only ") + Twine(SensitiveEntries.size()) + " unique sensitive entrypoints survived linking; at least 3 are required");
  return writeAtomically(Path, Data, Error);
}
