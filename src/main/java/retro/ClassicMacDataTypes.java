package retro;

import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.data.CategoryPath;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeConflictHandler;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.data.Pointer32DataType;
import ghidra.program.model.data.StructureDataType;
import ghidra.program.model.data.UnsignedIntegerDataType;
import ghidra.program.model.data.UnsignedShortDataType;

final class ClassicMacDataTypes {

	private static final CategoryPath CATEGORY_PATH = new CategoryPath("/ClassicMac");

	private ClassicMacDataTypes() {
	}

	static void register(DataTypeManager dataTypeManager) {
		dataTypeManager.resolve(point(), DataTypeConflictHandler.DEFAULT_HANDLER);
		dataTypeManager.resolve(rect(), DataTypeConflictHandler.DEFAULT_HANDLER);
		dataTypeManager.resolve(eventRecord(), DataTypeConflictHandler.DEFAULT_HANDLER);
		dataTypeManager.resolve(resourceForkHeader(), DataTypeConflictHandler.DEFAULT_HANDLER);
		dataTypeManager.resolve(resourceMapHeader(), DataTypeConflictHandler.DEFAULT_HANDLER);
		dataTypeManager.resolve(resourceTypeListEntry(), DataTypeConflictHandler.DEFAULT_HANDLER);
		dataTypeManager.resolve(resourceReferenceListEntry(), DataTypeConflictHandler.DEFAULT_HANDLER);
		dataTypeManager.resolve(code0Header(), DataTypeConflictHandler.DEFAULT_HANDLER);
		dataTypeManager.resolve(code0JumpTableEntry(), DataTypeConflictHandler.DEFAULT_HANDLER);
		dataTypeManager.resolve(sizeResource(), DataTypeConflictHandler.DEFAULT_HANDLER);
		dataTypeManager.resolve(menuInfo(), DataTypeConflictHandler.DEFAULT_HANDLER);
	}

	static DataType pointer32() {
		return Pointer32DataType.dataType;
	}

	static StructureDataType point() {
		StructureDataType structure = new StructureDataType(CATEGORY_PATH, "Point", 0);
		structure.add(UnsignedShortDataType.dataType, "v", "vertical coordinate");
		structure.add(UnsignedShortDataType.dataType, "h", "horizontal coordinate");
		return structure;
	}

	static StructureDataType rect() {
		StructureDataType structure = new StructureDataType(CATEGORY_PATH, "Rect", 0);
		structure.add(UnsignedShortDataType.dataType, "top", null);
		structure.add(UnsignedShortDataType.dataType, "left", null);
		structure.add(UnsignedShortDataType.dataType, "bottom", null);
		structure.add(UnsignedShortDataType.dataType, "right", null);
		return structure;
	}

	static StructureDataType eventRecord() {
		StructureDataType structure = new StructureDataType(CATEGORY_PATH, "EventRecord", 0);
		structure.add(UnsignedShortDataType.dataType, "what", "event code");
		structure.add(UnsignedIntegerDataType.dataType, "message", "event-specific message");
		structure.add(UnsignedIntegerDataType.dataType, "when", "tick count");
		structure.add(point(), "where", "mouse location");
		structure.add(UnsignedShortDataType.dataType, "modifiers", "modifier key flags");
		return structure;
	}

	static StructureDataType resourceForkHeader() {
		StructureDataType structure = new StructureDataType(CATEGORY_PATH, "ResourceForkHeader", 0);
		structure.add(UnsignedIntegerDataType.dataType, "dataOffset", null);
		structure.add(UnsignedIntegerDataType.dataType, "mapOffset", null);
		structure.add(UnsignedIntegerDataType.dataType, "dataLength", null);
		structure.add(UnsignedIntegerDataType.dataType, "mapLength", null);
		return structure;
	}

	static StructureDataType resourceMapHeader() {
		StructureDataType structure = new StructureDataType(CATEGORY_PATH, "ResourceMapHeader", 0);
		structure.add(resourceForkHeader(), "headerCopy", null);
		structure.add(UnsignedIntegerDataType.dataType, "nextResourceMapHandle", null);
		structure.add(UnsignedShortDataType.dataType, "fileReferenceNumber", null);
		structure.add(UnsignedShortDataType.dataType, "attributes", null);
		structure.add(UnsignedShortDataType.dataType, "typeListOffset", null);
		structure.add(UnsignedShortDataType.dataType, "nameListOffset", null);
		return structure;
	}

	static StructureDataType resourceTypeListEntry() {
		StructureDataType structure =
			new StructureDataType(CATEGORY_PATH, "ResourceTypeListEntry", 0);
		structure.add(new ArrayDataType(ByteDataType.dataType, 4, 1), "type", "four-character type");
		structure.add(UnsignedShortDataType.dataType, "resourceCountMinusOne", null);
		structure.add(UnsignedShortDataType.dataType, "referenceListOffset", null);
		return structure;
	}

	static StructureDataType resourceReferenceListEntry() {
		StructureDataType structure =
			new StructureDataType(CATEGORY_PATH, "ResourceReferenceListEntry", 0);
		structure.add(UnsignedShortDataType.dataType, "resourceId", null);
		structure.add(UnsignedShortDataType.dataType, "nameOffset", null);
		structure.add(ByteDataType.dataType, "attributes", null);
		structure.add(new ArrayDataType(ByteDataType.dataType, 3, 1), "dataOffset24",
			"24-bit offset from resource data area");
		structure.add(UnsignedIntegerDataType.dataType, "handle", null);
		return structure;
	}

	static StructureDataType code0Header() {
		StructureDataType structure = new StructureDataType(CATEGORY_PATH, "CODE0Header", 0);
		structure.add(UnsignedIntegerDataType.dataType, "resourceSize", null);
		structure.add(UnsignedIntegerDataType.dataType, "aboveA5Size", null);
		structure.add(UnsignedIntegerDataType.dataType, "belowA5Size", null);
		structure.add(UnsignedIntegerDataType.dataType, "jumpTableSize", null);
		structure.add(UnsignedIntegerDataType.dataType, "jumpTableA5Offset", null);
		return structure;
	}

	static StructureDataType code0JumpTableEntry() {
		StructureDataType structure =
			new StructureDataType(CATEGORY_PATH, "CODE0JumpTableEntry", 0);
		structure.add(UnsignedShortDataType.dataType, "offsetToCode", null);
		structure.add(UnsignedShortDataType.dataType, "pushOpcode", null);
		structure.add(UnsignedShortDataType.dataType, "codeResourceId", null);
		structure.add(UnsignedShortDataType.dataType, "loadSegTrap", null);
		return structure;
	}

	static StructureDataType sizeResource() {
		StructureDataType structure = new StructureDataType(CATEGORY_PATH, "SIZEResource", 0);
		structure.add(UnsignedShortDataType.dataType, "flags", null);
		structure.add(UnsignedIntegerDataType.dataType, "preferredHeapSize", null);
		structure.add(UnsignedIntegerDataType.dataType, "minimumHeapSize", null);
		return structure;
	}

	static StructureDataType menuInfo() {
		StructureDataType structure = new StructureDataType(CATEGORY_PATH, "MenuInfo", 0);
		structure.add(UnsignedShortDataType.dataType, "menuId", null);
		structure.add(UnsignedShortDataType.dataType, "menuWidth", null);
		structure.add(UnsignedShortDataType.dataType, "menuHeight", null);
		structure.add(UnsignedIntegerDataType.dataType, "menuProc", null);
		structure.add(UnsignedIntegerDataType.dataType, "enableFlags", null);
		structure.add(new ArrayDataType(ByteDataType.dataType, 256, 1), "menuData",
			"Pascal strings and item records");
		return structure;
	}
}
