# section-forge

Section-backed file copy exploiting NtExtendSection (MmExtendSection kernel path) for local file transfer without NtWriteFile.

## Mechanism

Two copy modes, both avoiding NtWriteFile to the destination entirely:

### Extend mode (mode 0)

1. Opens source file, maps as read-only section (page faults only, zero IRP_MJ_READ)
2. Creates destination file, sets initial 1-byte size
3. Creates data section backed by destination with MaximumSize=1 and SECTION_EXTEND_SIZE access
4. Maps section view with MEM_RESERVE (large VA reservation, only 1 committed page)
5. Calls NtExtendSection to grow backing file -- kernel path: MmExtendSection -> FsRtlSetFileSize (grows file) -> MiAllocateExtendSubsections + MiAppendSubsectionChain (commits previously reserved pages)
6. Copies source data through mapped view (memory write, zero IRPs)
7. Flushes dirty pages via NtFlushVirtualMemory -- Modified Page Writer (System PID 4) writes to disk

### Paging mode (mode 1)

1. Opens source file, maps as read-only section (page faults only, zero IRP_MJ_READ)
2. Creates destination file
3. Creates destination section with MaximumSize = source size (kernel auto-grows destination file)
4. Maps both sections, copies view-to-view (memory-to-memory, zero IRPs)
5. Flushes dirty pages -- Modified Page Writer (System PID 4) writes to disk

## ETW-TI Events

| Event | Status |
|-------|--------|
| ALLOCVM_REMOTE | Not generated (all operations local) |
| WRITEVM_REMOTE | Not generated (all operations local) |
| PROTECTEXECVM | Not generated (no protection changes) |
| SetContextThread | Not generated |
| QueueApcThread | Not generated |
| MapViewRemote | Not generated (self-process mapping only) |

## Minifilter IRP Activity

| IRP | Source file | Destination file |
|-----|-------------|-----------------|
| IRP_MJ_CREATE | Yes (unavoidable) | Yes (unavoidable) |
| IRP_MJ_READ | No (page faults handled by MmAccessFault) | N/A |
| IRP_MJ_WRITE | N/A | No (extend mode: section extension; paging mode: MaximumSize auto-grow) |
| IRP_MJ_SET_INFORMATION | No | Extend mode: FileEndOfFileInformation (initial 1-byte set) |
| IRP_MJ_CLEANUP/CLOSE | Yes | Yes |

Data reaches disk via the Modified Page Writer (System PID 4), not the calling process.

## Handle Access Masks

| Handle | Access Mask | Rationale |
|--------|------------|-----------|
| Source file (NtOpenFile) | GENERIC_READ \| SYNCHRONIZE | Read-only access for section-backed page faults |
| Dest file - extend (NtCreateFile) | GENERIC_READ \| GENERIC_WRITE \| SYNCHRONIZE | Read+write required for PAGE_READWRITE section creation |
| Dest file - paging (NtCreateFile) | GENERIC_READ \| GENERIC_WRITE \| SYNCHRONIZE | Read+write required for PAGE_READWRITE section creation |
| Source section (NtCreateSection) | SECTION_MAP_READ \| SECTION_QUERY | Read-only mapping |
| Dest section - extend (NtCreateSection) | SECTION_MAP_READ \| SECTION_MAP_WRITE \| SECTION_EXTEND_SIZE \| SECTION_QUERY | Write mapping + extend for NtExtendSection |
| Dest section - paging (NtCreateSection) | SECTION_MAP_READ \| SECTION_MAP_WRITE \| SECTION_QUERY | Write mapping only |

## Kernel Callbacks

- ObRegisterCallbacks: File handle creation visible with access masks listed above. No PROCESS_ALL_ACCESS or DELETE rights requested.
- PsSetCreateProcessNotifyRoutine: Not triggered (no process creation).

## Detection Logic

No known Sigma rules or public detection logic specifically target the NtExtendSection-based file copy pattern or the MaximumSize auto-grow pattern. Potential detection surfaces:

- File creation followed by section creation on the same file (generic, high false-positive)
- NtExtendSection calls on non-database files (uncommon API, low baseline)
- Modified Page Writer (System PID 4) writing to a file not opened by the process that created it (requires kernel-level correlation)
- Section-mapped file access patterns without corresponding IRP_MJ_READ (requires minifilter-level instrumentation)

## Build

```
make
make verify
```

## Usage

```
section_forge <mode> <source_path> <destination_path>

  mode 0 = extend  (NtExtendSection path)
  mode 1 = paging  (MaximumSize auto-grow path)
```

## OPSEC Notes

- Zero NtWriteFile calls to destination in both modes
- Source read via section-mapped page faults (zero IRP_MJ_READ)
- All NT APIs resolved via PEB walk + DJB2 hash (zero string residue)
- Indirect syscalls via Hell's Hall SSN resolution
- Return-address spoofing on all calls except NtCreateFile (11-param limit)
- No special privileges required -- standard user FILE_WRITE_DATA access sufficient
- Handle access masks minimized per operation
- All handles and views cleaned up on all paths including errors

## License

MIT
