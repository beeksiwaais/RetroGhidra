/* ###
 * IP: GHIDRA
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 * 
 *      http://www.apache.org/licenses/LICENSE-2.0
 * 
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package retro;

import java.io.IOException;
import java.math.BigInteger;
import java.util.*;

import ghidra.app.util.MemoryBlockUtils;
import ghidra.app.util.Option;
import ghidra.app.util.bin.BinaryReader;
import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.importer.MessageLog;
import ghidra.app.util.opinion.LoadSpec;
import ghidra.program.database.mem.FileBytes;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.LanguageCompilerSpecPair;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.util.Msg;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * A {@link Loader} for loading Classic Macintosh resource forks.
 */
public class ClassicMacResourceForkLoader extends RetroProgramWrapperLoader {

    private static final String RSRC_NAME = "Classic Macintosh Resource Fork";
    private static final int RSRC_HEADER_LEN = 16;
    private static final int RSRC_MAP_HEADER_OFFSET_TO_TYPE_LIST_OFFSET = 8;
    private static final int RSRC_TYPE_LIST_ENTRY_SIZE = 8;
    private static final int RSRC_RESOURCE_LIST_ENTRY_SIZE = 12;
    private static final int RSRC_CODE_NEAR_HEADER_SIZE = 4;
    private static final int LOW_MEMORY_GLOBALS_SIZE = 0x2000;
    private static final int CODE_LOAD_BASE = 0x100000;
    private static final int RESOURCE_METADATA_BASE = 0x180000;
    private static final int A5_WORLD_BASE = 0x200000;

    private enum LowMemoryDataType {
        BYTE,
        WORD,
        LONG,
        POINTER
    }

    private record LowMemoryGlobal(int offset, String name, LowMemoryDataType type) {}
    private record CodeRange(Address start, Address end) {}
    private record TrapName(int opcode, String name) {}
    private record DecodedTrap(int opcode, int baseOpcode, String name, boolean toolbox,
            boolean autoPop, boolean osReturnsA0, boolean osHfsDispatch, boolean osAsyncOrSystemHeap) {}

    private static final LowMemoryGlobal[] LOW_MEMORY_GLOBALS = {
        new LowMemoryGlobal(0x0108, "MemTop", LowMemoryDataType.POINTER),
        new LowMemoryGlobal(0x010c, "BufPtr", LowMemoryDataType.POINTER),
        new LowMemoryGlobal(0x0110, "StkLowPtr", LowMemoryDataType.POINTER),
        new LowMemoryGlobal(0x0114, "HeapEnd", LowMemoryDataType.POINTER),
        new LowMemoryGlobal(0x0118, "TheZone", LowMemoryDataType.POINTER),
        new LowMemoryGlobal(0x011c, "UTableBase", LowMemoryDataType.POINTER),
        new LowMemoryGlobal(0x0120, "MacJmp", LowMemoryDataType.POINTER),
        new LowMemoryGlobal(0x0130, "ApplLimit", LowMemoryDataType.POINTER),
        new LowMemoryGlobal(0x0144, "SysEvtMask", LowMemoryDataType.WORD),
        new LowMemoryGlobal(0x016a, "Ticks", LowMemoryDataType.LONG),
        new LowMemoryGlobal(0x020c, "Time", LowMemoryDataType.LONG),
        new LowMemoryGlobal(0x028e, "ROM85", LowMemoryDataType.WORD),
        new LowMemoryGlobal(0x0290, "PortAUse", LowMemoryDataType.BYTE),
        new LowMemoryGlobal(0x0291, "PortBUse", LowMemoryDataType.BYTE),
        new LowMemoryGlobal(0x02a6, "SysZone", LowMemoryDataType.POINTER),
        new LowMemoryGlobal(0x02aa, "ApplZone", LowMemoryDataType.POINTER),
        new LowMemoryGlobal(0x02ae, "ROMBase", LowMemoryDataType.POINTER),
        new LowMemoryGlobal(0x02b2, "RAMBase", LowMemoryDataType.POINTER),
        new LowMemoryGlobal(0x02e0, "FinderName", LowMemoryDataType.POINTER),
        new LowMemoryGlobal(0x031a, "Lo3Bytes", LowMemoryDataType.LONG),
        new LowMemoryGlobal(0x0824, "ScrnBase", LowMemoryDataType.POINTER),
        new LowMemoryGlobal(0x0828, "MTemp", LowMemoryDataType.LONG),
        new LowMemoryGlobal(0x0900, "CurApRefNum", LowMemoryDataType.WORD),
        new LowMemoryGlobal(0x0904, "CurrentA5", LowMemoryDataType.POINTER),
        new LowMemoryGlobal(0x0908, "CurStackBase", LowMemoryDataType.POINTER),
        new LowMemoryGlobal(0x0910, "CurApName", LowMemoryDataType.POINTER),
        new LowMemoryGlobal(0x0934, "CurJTOffset", LowMemoryDataType.WORD),
        new LowMemoryGlobal(0x0baa, "MBarHeight", LowMemoryDataType.WORD),
    };

    private static final TrapName[] TRAP_NAMES = {
        new TrapName(0xa000, "_Open"),
        new TrapName(0xa001, "_Close"),
        new TrapName(0xa002, "_Read"),
        new TrapName(0xa003, "_Write"),
        new TrapName(0xa004, "_Control"),
        new TrapName(0xa005, "_Status"),
        new TrapName(0xa006, "_KillIO"),
        new TrapName(0xa007, "_GetVolInfo"),
        new TrapName(0xa008, "_Create"),
        new TrapName(0xa009, "_Delete"),
        new TrapName(0xa00a, "_OpenRF"),
        new TrapName(0xa00b, "_Rename"),
        new TrapName(0xa00c, "_GetFileInfo"),
        new TrapName(0xa00d, "_SetFileInfo"),
        new TrapName(0xa00e, "_UnmountVol"),
        new TrapName(0xa00f, "_MountVol"),
        new TrapName(0xa010, "_Allocate"),
        new TrapName(0xa011, "_GetEOF"),
        new TrapName(0xa012, "_SetEOF"),
        new TrapName(0xa013, "_FlushVol"),
        new TrapName(0xa014, "_GetVol"),
        new TrapName(0xa015, "_SetVol"),
        new TrapName(0xa019, "_InitZone"),
        new TrapName(0xa01a, "_GetZone"),
        new TrapName(0xa01b, "_SetZone"),
        new TrapName(0xa01c, "_FreeMem"),
        new TrapName(0xa01d, "_MaxMem"),
        new TrapName(0xa01e, "_NewPtr"),
        new TrapName(0xa01f, "_DisposePtr"),
        new TrapName(0xa020, "_SetPtrSize"),
        new TrapName(0xa021, "_GetPtrSize"),
        new TrapName(0xa022, "_NewHandle"),
        new TrapName(0xa023, "_DisposeHandle"),
        new TrapName(0xa024, "_SetHandleSize"),
        new TrapName(0xa025, "_GetHandleSize"),
        new TrapName(0xa026, "_HandleZone"),
        new TrapName(0xa027, "_ReallocHandle"),
        new TrapName(0xa028, "_RecoverHandle"),
        new TrapName(0xa029, "_HLock"),
        new TrapName(0xa02a, "_HUnlock"),
        new TrapName(0xa02b, "_EmptyHandle"),
        new TrapName(0xa02c, "_InitApplZone"),
        new TrapName(0xa02d, "_SetApplLimit"),
        new TrapName(0xa02e, "_BlockMove"),
        new TrapName(0xa02f, "_PostEvent"),
        new TrapName(0xa030, "_OSEventAvail"),
        new TrapName(0xa031, "_GetOSEvent"),
        new TrapName(0xa032, "_FlushEvents"),
        new TrapName(0xa03b, "_Delay"),
        new TrapName(0xa03c, "_CmpString"),
        new TrapName(0xa046, "_GetTrapAddress"),
        new TrapName(0xa047, "_SetTrapAddress"),
        new TrapName(0xa048, "_PtrZone"),
        new TrapName(0xa049, "_HPurge"),
        new TrapName(0xa04a, "_HNoPurge"),
        new TrapName(0xa04b, "_SetGrowZone"),
        new TrapName(0xa04c, "_CompactMem"),
        new TrapName(0xa04d, "_PurgeMem"),
        new TrapName(0xa055, "_StripAddress"),
        new TrapName(0xa060, "_HFSDispatch"),
        new TrapName(0xa061, "_MaxBlock"),
        new TrapName(0xa062, "_PurgeSpace"),
        new TrapName(0xa063, "_MaxApplZone"),
        new TrapName(0xa064, "_MoveHHi"),
        new TrapName(0xa065, "_StackSpace"),
        new TrapName(0xa066, "_NewEmptyHandle"),
        new TrapName(0xa86e, "_InitGraf"),
        new TrapName(0xa873, "_SetPort"),
        new TrapName(0xa874, "_GetPort"),
        new TrapName(0xa875, "_GrafDevice"),
        new TrapName(0xa877, "_PortSize"),
        new TrapName(0xa878, "_MovePortTo"),
        new TrapName(0xa879, "_SetOrigin"),
        new TrapName(0xa87a, "_SetClip"),
        new TrapName(0xa87b, "_GetClip"),
        new TrapName(0xa87c, "_ClipRect"),
        new TrapName(0xa87d, "_BackPat"),
        new TrapName(0xa887, "_HideCursor"),
        new TrapName(0xa888, "_ShowCursor"),
        new TrapName(0xa89a, "_LineTo"),
        new TrapName(0xa8a1, "_MoveTo"),
        new TrapName(0xa8d0, "_UnpackBits"),
        new TrapName(0xa8d8, "_NewRgn"),
        new TrapName(0xa8d9, "_DisposeRgn"),
        new TrapName(0xa8f6, "_DrawPicture"),
        new TrapName(0xa8fe, "_NewWindow"),
        new TrapName(0xa912, "_InitWindows"),
        new TrapName(0xa913, "_NewWindow"),
        new TrapName(0xa91f, "_SelectWindow"),
        new TrapName(0xa925, "_DragWindow"),
        new TrapName(0xa92d, "_CloseWindow"),
        new TrapName(0xa930, "_InitMenus"),
        new TrapName(0xa935, "_InsertMenu"),
        new TrapName(0xa94d, "_AddResMenu"),
        new TrapName(0xa950, "_CountMItems"),
        new TrapName(0xa95d, "_DrawMenuBar"),
        new TrapName(0xa970, "_GetNextEvent"),
        new TrapName(0xa971, "_EventAvail"),
        new TrapName(0xa977, "_WaitMouseUp"),
        new TrapName(0xa991, "_ModalDialog"),
        new TrapName(0xa992, "_DetachResource"),
        new TrapName(0xa994, "_SetResLoad"),
        new TrapName(0xa997, "_ChangedResource"),
        new TrapName(0xa998, "_AddResource"),
        new TrapName(0xa999, "_UpdateResFile"),
        new TrapName(0xa99a, "_WriteResource"),
        new TrapName(0xa99b, "_ReleaseResource"),
        new TrapName(0xa99c, "_GetResourceSizeOnDisk"),
        new TrapName(0xa99d, "_GetMaxResourceSize"),
        new TrapName(0xa99e, "_GetResource"),
        new TrapName(0xa99f, "_Get1Resource"),
        new TrapName(0xa9a0, "_GetResource"),
        new TrapName(0xa9a1, "_GetNamedResource"),
        new TrapName(0xa9a2, "_Get1NamedResource"),
        new TrapName(0xa9a3, "_LoadResource"),
        new TrapName(0xa9a5, "_SizeRsrc"),
        new TrapName(0xa9a6, "_GetResAttrs"),
        new TrapName(0xa9a7, "_SetResAttrs"),
        new TrapName(0xa9a8, "_GetResInfo"),
        new TrapName(0xa9a9, "_SetResInfo"),
        new TrapName(0xa9aa, "_GetResFileAttrs"),
        new TrapName(0xa9ab, "_SetResFileAttrs"),
        new TrapName(0xa9b0, "_InitResources"),
        new TrapName(0xa9b1, "_RsrcZoneInit"),
        new TrapName(0xa9b2, "_SystemEvent"),
        new TrapName(0xa9b3, "_SystemClick"),
        new TrapName(0xa9b4, "_SystemTask"),
        new TrapName(0xa9b5, "_SystemMenu"),
        new TrapName(0xa9b6, "_OpenDeskAcc"),
        new TrapName(0xa9b7, "_CloseDeskAcc"),
        new TrapName(0xa9c8, "_SysBeep"),
        new TrapName(0xa9cc, "_TEInit"),
        new TrapName(0xa9ce, "_TextBox"),
        new TrapName(0xa9d2, "_TENew"),
        new TrapName(0xa9d3, "_TEUpdate"),
        new TrapName(0xa9d4, "_TEClick"),
        new TrapName(0xa9d5, "_TECopy"),
        new TrapName(0xa9d6, "_TECut"),
        new TrapName(0xa9db, "_TEPaste"),
        new TrapName(0xa9dc, "_TEKey"),
        new TrapName(0xa9de, "_TEInsert"),
        new TrapName(0xa9f0, "_LoadSeg"),
        new TrapName(0xa9f1, "_UnLoadSeg"),
        new TrapName(0xa9f4, "_ExitToShell"),
        new TrapName(0xa9ff, "_Debugger"),
        new TrapName(0xabff, "_DebugStr"),
    };

    // store these in findSupportedLoadSpecs() for use in load()
    long dataOffset = -1;
    long resourceTypeListOffset = -1;
    long resourceTypeListCodeResourceOffset = -1;

    @Override
    public String getName() {
        return RSRC_NAME;
    }

    // lower numbers have higher priority
    // 50 seems to be standard, raw uses 100
    // RetroGhidra Loaders that don't have magic numbers should use 60
    @Override
    public int getTierPriority() {
        return 60;
    }

    @Override
    public Collection<LoadSpec> findSupportedLoadSpecs(ByteProvider provider) throws IOException {
        List<LoadSpec> loadSpecs = new ArrayList<>();

        final long fileSize = provider.length();
        if (fileSize < RSRC_HEADER_LEN) return loadSpecs;

        BinaryReader reader = new BinaryReader(provider, false);

        // 1.12 Resource header
        int[] header = reader.readNextIntArray(4);
        // no u32 in java, reinterpret as u32
        // 1.12 Offset from beginning of resource fork to resource data: 4
        this.dataOffset = header[0] & 0xFFFFFFFFL;
        // 1.12 Offset from beginning of resource fork to resource map: 4
        final long mapOffset = header[1] & 0xFFFFFFFFL;
        // 1.12 Length of resource data: 4
        final long dataLen = header[2] & 0xFFFFFFFFL;
        // 1.12 Length of resource map: 4
        final long mapLen = header[3] & 0xFFFFFFFFL;

        // header fields within the bounds of the file, otherwise false positive
        if (fileSize < dataOffset + dataLen
                || fileSize < mapOffset + mapLen
                || fileSize < mapOffset + RSRC_HEADER_LEN)
            return loadSpecs;

        // header matches dupe header at offset mapOffset, otherwise false positive
        if (!Arrays.equals(header, reader.readIntArray(mapOffset, 4))) return loadSpecs;

        // 1.14 Skip copy of resource header
        // 1.14   and handle to next resource map, file reference number, Resource fork attributes
        reader.setPointerIndex(mapOffset + RSRC_HEADER_LEN + RSRC_MAP_HEADER_OFFSET_TO_TYPE_LIST_OFFSET);
        // 1.14 Offset from beginning of map to resource type list
        final int typeListOffset = reader.readNextUnsignedShort();

        // In figure 1.14 this is *before* the type list, *not* part of it
        //   but adding the offsets from 1.12 and 1.14 brings us here
        this.resourceTypeListOffset = mapOffset + typeListOffset;

        // 1.14 Number of types in the map minus 1
        reader.setPointerIndex(resourceTypeListOffset);
        final int typeCount = readAndIncNextUnsignedShort(reader);

        // each different resource type
        for (int i = 0; i < typeCount; i++) {
            // 1.15 Item in a resource type list
            // + 2 to skip the number of types field
            long resourceTypeListEntryOffset = mapOffset + typeListOffset + 2 + i * RSRC_TYPE_LIST_ENTRY_SIZE;
            reader.setPointerIndex(resourceTypeListEntryOffset);
            // 1.15 Resource type
            if (!reader.readNextAsciiString(4).equals("CODE")) continue;

            this.resourceTypeListCodeResourceOffset = resourceTypeListEntryOffset;

            // 68020 etc are treated as 'variants'
            loadSpecs.add(new LoadSpec(this, 0, new LanguageCompilerSpecPair("68000:BE:32:default", "default"), true));
            break;
        }

        return loadSpecs;
    }

    @Override
    protected void load(ByteProvider provider, LoadSpec loadSpec, List<Option> options,
            Program program, TaskMonitor monitor, MessageLog log)
            throws CancelledException, IOException {

        OptionalLong maybeOffsetOfCode0Resource = OptionalLong.empty();
        OptionalLong maybeCode0DataOffset = OptionalLong.empty();
        int nextLoadAddress = CODE_LOAD_BASE;
        // a map/dictionary/associative array from a resource ID to a loadAddress
        Map<Integer, Integer> resourceIdToLoadAddress = new HashMap<>();
        List<CodeRange> codeRanges = new ArrayList<>();

        BinaryReader reader = new BinaryReader(provider, false);
        AddressSpace addressSpace = program.getAddressFactory().getDefaultAddressSpace();
        SymbolTable symbolTable = program.getSymbolTable();

        ClassicMacDataTypes.register(program.getDataTypeManager());
        applyResourceForkDataTypes(program, addressSpace, provider, monitor, log);
        createLowMemoryGlobals(program, addressSpace, symbolTable, log);

        // go straight to the CODE resource, skipping the type field
        reader.setPointerIndex(this.resourceTypeListCodeResourceOffset + 4);

        // 1.15 Number of resources of this type in map minus 1
        long countOfCodeResources = readAndIncNextUnsignedShort(reader);

        // 1.15 Offset from beginning of resource type list to reference list for this type
        final int resListOffset = reader.readNextUnsignedShort();
        final long resListEntriesOffset = this.resourceTypeListOffset + resListOffset;

        // each CODE resource
        for (int ri = 0; ri < countOfCodeResources; ri++) {
            // 1.16 Entry in the reference list for a resource type
            long resListEntryOffset = resListEntriesOffset + ri * RSRC_RESOURCE_LIST_ENTRY_SIZE;
            applyResourceReferenceDataType(program, addressSpace, resListEntryOffset, log);
            reader.setPointerIndex(resListEntryOffset);
            // 1.16 Resource ID
            final int id = reader.readNextUnsignedShort();

            // skip Offset from beginning of resource name list to resource name
            //   and Resource attributes
            reader.readNextByteArray(3);

            // 1.16 Offset from beginning of resource data to data for this resource
            final int offsetToResData = readNextUnsigned24(reader);

            reader.setPointerIndex(this.dataOffset + offsetToResData);
            // 1.18 Length of resource data for a single resource
            final long resourceLen = reader.readNextUnsignedInt();

            // We are now at the start of the 'CODE' resource data
            // 'CODE' id 0 has a different format to other 'CODE' resources

            if (id == 0) {
                maybeOffsetOfCode0Resource = OptionalLong.of(dataOffset + offsetToResData);
                maybeCode0DataOffset = OptionalLong.of(offsetToResData);
                continue;
            }

            // offset of 1st jump table entry for near model, or 0xffff for far model
            if (reader.readNextUnsignedShort() == 0xffff) {
                Msg.error(this, "Far model not supported yet.");
                continue;
            }

            final int thisResHeaderSize = RSRC_CODE_NEAR_HEADER_SIZE;
            final int thisResFooterSize = 0;

            long codeSize = resourceLen - thisResHeaderSize - thisResFooterSize;
            long codeFileOffset = dataOffset + offsetToResData + 4 + thisResHeaderSize;

            try {
                FileBytes fileBytes = MemoryBlockUtils.createFileBytes(program, provider, monitor);

                MemoryBlock block = program.getMemory().createInitializedBlock(
                    "CODE " + id,                                           // name
                    addressSpace.getAddress(nextLoadAddress),               // start
                    fileBytes,                                              // filebytes
                    codeFileOffset,                                          // offset
                    codeSize,                                               // size
                    false);                                                 // overlay
                block.setWrite(true);
                codeRanges.add(new CodeRange(block.getStart(), block.getEnd()));
                annotateTraps(provider, program, codeFileOffset, block.getStart(), codeSize, log);
            } catch (Exception e) {
                log.appendException(e);
            }

            // we need this later when we process the jump table
            resourceIdToLoadAddress.put(id, nextLoadAddress);

            // round up to the next 16-bit / 2-byte boundary
            nextLoadAddress += (codeSize + 0x01) & ~0x01;
        }

        // all code resources have been analysed. now we need to use
        // the CODE0 jump table to find the exported function addresses
        // the first one is the entry point. (some are invalid / zeroed)

        // we need CODE0 for the jump table and at least one normal CODE resource
        if (countOfCodeResources < 2 || maybeOffsetOfCode0Resource.isEmpty()) return;

        long code0Offset = maybeOffsetOfCode0Resource.getAsLong();
        maybeCode0DataOffset.ifPresent(offset -> applyCode0DataType(program, addressSpace, offset, log));
        reader.setPointerIndex(code0Offset);
        final long sizeInBytes = reader.readNextUnsignedInt();
        final long aboveA5Size = reader.readNextUnsignedInt();
        final long belowA5Size = reader.readNextUnsignedInt();
        final long jumpTableSize = reader.readNextUnsignedInt();
        final long jumpTableA5Offset = reader.readNextUnsignedInt();
        if (sizeInBytes < 16 || jumpTableSize <= 0 ||
                jumpTableA5Offset + jumpTableSize > sizeInBytes) {
            log.appendMsg("Invalid CODE 0 jump table size: " + jumpTableSize);
            return;
        }
        final int numEntries = (int) (jumpTableSize / 8);
        final long jumpTableFileOffset = code0Offset + 4 + jumpTableA5Offset;

        Address currentA5 = createA5World(program, addressSpace, symbolTable, aboveA5Size,
            belowA5Size, jumpTableSize, jumpTableA5Offset, log);
        setA5RegisterValue(program, codeRanges, currentA5, log);

        // each entry in the jump table
        for (int j = 0; j < numEntries; j++) {
            reader.setPointerIndex(jumpTableFileOffset + 8L * j);
            final long offsetToCode = reader.readNextUnsignedShort() & 0xFFFFL;
            final int pushOpcode = reader.readNextUnsignedShort();
            final int jumptableID = reader.readNextUnsignedShort();
            final int trapOpcode = reader.readNextUnsignedShort();

            if (pushOpcode != 0x3f3c || trapOpcode != 0xa9f0) continue;

            // before we can add the symbol we have to find the CODE resource
            // this entry refers to, get its offset field, and add this offset field
            for (int cri = 0; cri < countOfCodeResources; cri++) {
                final long resListEntryOffset2 = resListEntriesOffset + cri * RSRC_RESOURCE_LIST_ENTRY_SIZE;
                // 1.16 Resource ID
                reader.setPointerIndex(resListEntryOffset2);
                final int resourceID = reader.readNextUnsignedShort();
                if (resourceID != jumptableID) continue;

                // get the load address for this resource id from the map
                long loadAddress = resourceIdToLoadAddress.get(resourceID);

                Address codeAddr = addressSpace.getAddress(loadAddress + offsetToCode);

                try {
                    symbolTable.addExternalEntryPoint(codeAddr);
                    symbolTable.createLabel(
                        codeAddr,
                        j == 0 ? "entry" : "export_" + j + "_CODE_" + jumptableID,
                        SourceType.ANALYSIS
                    );
                    if (currentA5 != null) {
                        Address jumpTableEntry = currentA5.add(jumpTableA5Offset + 8L * j);
                        symbolTable.createLabel(jumpTableEntry, "JT_" + j + "_CODE_" + jumptableID,
                            SourceType.ANALYSIS);
                        program.getListing().setComment(jumpTableEntry, CommentType.EOL,
                            "CODE " + jumptableID + " entry offset $" +
                                Long.toHexString(offsetToCode));
                    }
                } catch (Exception e) {
                    log.appendException(e);
                }

                break;
            }
        }
    }

    private void applyCode0DataType(Program program, AddressSpace addressSpace, long offsetToResData,
            MessageLog log) {
        try {
            program.getListing().createData(
                addressSpace.getAddress(RESOURCE_METADATA_BASE + dataOffset + offsetToResData),
                ClassicMacDataTypes.code0Header());
        } catch (Exception e) {
            log.appendException(e);
        }
    }

    private void applyResourceReferenceDataType(Program program, AddressSpace addressSpace,
            long resListEntryOffset, MessageLog log) {
        try {
            program.getListing().createData(
                addressSpace.getAddress(RESOURCE_METADATA_BASE + resListEntryOffset),
                ClassicMacDataTypes.resourceReferenceListEntry());
        } catch (Exception e) {
            log.appendException(e);
        }
    }

    private static void createLowMemoryGlobals(Program program, AddressSpace addressSpace,
            SymbolTable symbolTable, MessageLog log) {
        try {
            Memory memory = program.getMemory();
            MemoryBlock block = memory.createUninitializedBlock(
                "LowMem",
                addressSpace.getAddress(0),
                LOW_MEMORY_GLOBALS_SIZE,
                false);
            block.setRead(true);
            block.setWrite(true);
            block.setExecute(false);

            for (LowMemoryGlobal global : LOW_MEMORY_GLOBALS) {
                Address address = addressSpace.getAddress(global.offset());
                symbolTable.createLabel(address, global.name(), SourceType.ANALYSIS);
                program.getListing().createData(address, dataTypeForLowMemory(global.type()));
            }
        } catch (Exception e) {
            log.appendException(e);
        }
    }

    private static Address createA5World(Program program, AddressSpace addressSpace,
            SymbolTable symbolTable, long aboveA5Size, long belowA5Size, long jumpTableSize,
            long jumpTableA5Offset, MessageLog log) {
        try {
            if (aboveA5Size <= 0 || aboveA5Size > Integer.MAX_VALUE ||
                    belowA5Size < 0 || belowA5Size > Integer.MAX_VALUE) {
                return null;
            }

            Address currentA5 = addressSpace.getAddress(A5_WORLD_BASE + belowA5Size);
            Address a5WorldStart = currentA5.subtract(belowA5Size);
            long a5WorldSize = belowA5Size + aboveA5Size;

            MemoryBlock block = program.getMemory().createUninitializedBlock(
                "A5World",
                a5WorldStart,
                a5WorldSize,
                false);
            block.setRead(true);
            block.setWrite(true);
            block.setExecute(false);

            symbolTable.createLabel(currentA5, "CurrentA5_value", SourceType.ANALYSIS);
            if (belowA5Size > 0) {
                symbolTable.createLabel(a5WorldStart, "A5_globals_start", SourceType.ANALYSIS);
            }
            symbolTable.createLabel(currentA5.add(0), "A5_application_parameters",
                SourceType.ANALYSIS);
            symbolTable.createLabel(currentA5.add(jumpTableA5Offset), "A5_jump_table",
                SourceType.ANALYSIS);
            for (long offset = 0; offset + 7 < jumpTableSize; offset += 8) {
                program.getListing().createData(currentA5.add(jumpTableA5Offset + offset),
                    ClassicMacDataTypes.code0JumpTableEntry());
            }

            program.getListing().setComment(currentA5, CommentType.PRE,
                "Synthetic Classic Mac A5 world. A5 points here; globals are negative " +
                    "offsets, application parameters and jump table are positive offsets.");
            program.getListing().setComment(currentA5.add(jumpTableA5Offset), CommentType.PRE,
                "CODE 0 jump table: " + jumpTableSize + " bytes at A5+$" +
                    Long.toHexString(jumpTableA5Offset) + ".");
            return currentA5;
        } catch (Exception e) {
            log.appendException(e);
            return null;
        }
    }

    private static void setA5RegisterValue(Program program, List<CodeRange> codeRanges,
            Address currentA5, MessageLog log) {
        if (currentA5 == null) {
            return;
        }

        try {
            Register a5 = program.getProgramContext().getRegister("A5");
            if (a5 == null) {
                return;
            }

            BigInteger a5Value = BigInteger.valueOf(currentA5.getOffset());
            for (CodeRange range : codeRanges) {
                program.getProgramContext().setValue(a5, range.start(), range.end(), a5Value);
            }
        } catch (Exception e) {
            log.appendException(e);
        }
    }

    private void applyResourceForkDataTypes(Program program, AddressSpace addressSpace,
            ByteProvider provider, TaskMonitor monitor, MessageLog log) {
        try {
            FileBytes fileBytes = MemoryBlockUtils.createFileBytes(program, provider, monitor);
            MemoryBlock block = program.getMemory().createInitializedBlock(
                "RSRC metadata",
                addressSpace.getAddress(RESOURCE_METADATA_BASE),
                fileBytes,
                0,
                provider.length(),
                false);
            block.setRead(true);
            block.setWrite(false);
            block.setExecute(false);

            Listing listing = program.getListing();
            listing.createData(addressSpace.getAddress(RESOURCE_METADATA_BASE),
                ClassicMacDataTypes.resourceForkHeader());
            listing.createData(addressSpace.getAddress(RESOURCE_METADATA_BASE + resourceTypeListOffset),
                ClassicMacDataTypes.resourceTypeListEntry());
            listing.createData(addressSpace.getAddress(RESOURCE_METADATA_BASE + resourceTypeListCodeResourceOffset),
                ClassicMacDataTypes.resourceTypeListEntry());
        } catch (Exception e) {
            log.appendException(e);
        }
    }

    private static ghidra.program.model.data.DataType dataTypeForLowMemory(LowMemoryDataType type) {
        return switch (type) {
            case BYTE -> ghidra.program.model.data.ByteDataType.dataType;
            case WORD -> ghidra.program.model.data.UnsignedShortDataType.dataType;
            case LONG -> ghidra.program.model.data.UnsignedIntegerDataType.dataType;
            case POINTER -> ClassicMacDataTypes.pointer32();
        };
    }

    private static Map<Integer, String> trapNameMap() {
        Map<Integer, String> map = new HashMap<>();
        for (TrapName trapName : TRAP_NAMES) {
            map.put(trapName.opcode(), trapName.name());
        }
        return map;
    }

    private static void annotateTraps(ByteProvider provider, Program program, long fileOffset,
            Address loadAddress, long codeSize, MessageLog log) {
        Map<Integer, String> trapNames = trapNameMap();
        Listing listing = program.getListing();

        try {
            for (long offset = 0; offset + 1 < codeSize; offset += 2) {
                int opcode = ((provider.readByte(fileOffset + offset) & 0xff) << 8) |
                    (provider.readByte(fileOffset + offset + 1) & 0xff);
                if ((opcode & 0xf000) != 0xa000) {
                    continue;
                }

                DecodedTrap trap = decodeTrap(opcode, trapNames);

                Address trapAddress = loadAddress.add(offset);
                appendEolComment(listing, trapAddress, trapComment(trap));
            }
        } catch (Exception e) {
            log.appendException(e);
        }
    }

    private static DecodedTrap decodeTrap(int opcode, Map<Integer, String> trapNames) {
        boolean toolbox = (opcode & 0x0800) != 0;
        boolean autoPop = toolbox && (opcode & 0x0400) != 0;
        int baseOpcode = autoPop ? opcode & ~0x0400 : opcode;
        String trapName = trapNames.get(baseOpcode);
        if (trapName == null) {
            trapName = String.format("_ATrap_%04X", baseOpcode);
        }

        boolean osReturnsA0 = !toolbox && (opcode & 0x0100) != 0;
        boolean osHfsDispatch = !toolbox && (opcode & 0x0200) != 0;
        boolean osAsyncOrSystemHeap = !toolbox && (opcode & 0x0400) != 0;
        return new DecodedTrap(opcode, baseOpcode, trapName, toolbox, autoPop, osReturnsA0,
            osHfsDispatch, osAsyncOrSystemHeap);
    }

    private static String trapComment(DecodedTrap trap) {
        List<String> flags = new ArrayList<>();
        flags.add(trap.toolbox() ? "Toolbox" : "OS");
        if (trap.autoPop()) {
            flags.add("auto-pop");
        }
        if (trap.osReturnsA0()) {
            flags.add("returns A0");
        }
        if (trap.osHfsDispatch()) {
            flags.add("HFS");
        }
        if (trap.osAsyncOrSystemHeap()) {
            flags.add("async/system-heap");
        }

        if (trap.opcode() == trap.baseOpcode()) {
            return String.format("%s [%s]", trap.name(), String.join(", ", flags));
        }
        return String.format("%s [%s; opcode $%04X, base $%04X]", trap.name(),
            String.join(", ", flags), trap.opcode(), trap.baseOpcode());
    }

    private static void appendEolComment(Listing listing, Address address, String newComment) {
        String oldComment = listing.getComment(CommentType.EOL, address);
        if (oldComment == null || oldComment.isBlank()) {
            listing.setComment(address, CommentType.EOL, newComment);
        }
        else if (!oldComment.contains(newComment)) {
            listing.setComment(address, CommentType.EOL, oldComment + "\n" + newComment);
        }
    }

    private static int readAndIncNextUnsignedShort(BinaryReader reader) throws IOException {
        final int val = reader.readNextUnsignedShort();
        return (val == 0xffff) ? 0 : val + 1;
    }

    private static int readNextUnsigned24(BinaryReader reader) throws IOException {
        final int offsetToResDataHi16 = reader.readNextUnsignedShort();
        final int offsetToResDataLo8 = reader.readNextUnsignedByte();
        return (offsetToResDataHi16 << 8) | offsetToResDataLo8;
    }
}
