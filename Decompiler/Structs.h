#pragma once
#include <iostream>
#include <vector>
#include "BlobKind.h"

struct PEOffsets
{
	uint32_t e_lfanew;
	size_t fileHeaderOffset;
	size_t optionalHeaderOffset;
	size_t sectionHeadersOffset;
	uint16_t numberOfSections;
	uint16_t sizeOfOptionalHeader;
};

// Section header structure
struct SectionHeader
{
	char Name[8];
	uint32_t VirtualSize;
	uint32_t VirtualAddress;
	uint32_t SizeOfRawData;
	uint32_t PointerToRawData;
	uint32_t PointerToRelocations;
	uint32_t PointerToLinenumbers;
	uint16_t NumberOfRelocations;
	uint16_t NumberOfLinenumbers;
	uint32_t Characteristics;
};

struct SectionInfo
{
	std::string name;
	uint32_t virtualAddress = 0;
	uint32_t virtualSize = 0;
	uint32_t pointerToRawData = 0;
	uint32_t sizeOfRawData = 0;
};

struct CLIHeader
{
	uint32_t cliHeaderSize;
	uint16_t majorRuntimeVersion;
	uint16_t minorRuntimeVersion;
	uint32_t metadataRVA;
	uint32_t metadataSize;
	uint32_t flags;  // CLI flags (ILOnly, 32bitRequired, etc.)
	uint32_t entryPointToken; //the method where execution starts.
	uint32_t resourcesRVA;
	uint32_t resourcesSize;
	uint32_t strongNameSignatureRVA; //for security purposes (to ensure the file is not corrupted) - not sure if we will use it
	uint32_t strongNameSignatureSize;
};

// Struct to store a stream's information
struct MetadataStreamInfo {
	std::string name;
	uint32_t offset; // offset from metadata start
	uint32_t size;
};

// Struct for metadata root info
struct MetadataHeaderInfo {
	uint32_t signature;
	uint16_t majorVersion;
	uint16_t minorVersion;
	uint32_t reserved;
	uint32_t versionLength;
	std::string versionString;
	uint16_t flags;
	uint16_t streamsCount;
	std::vector<MetadataStreamInfo> streams;
};


struct MetadataTableInfo {
	uint8_t reserved;
	uint8_t majorVersion;
	uint8_t minorVersion;
	uint8_t heapSizes;
	uint8_t reserved2;
	uint64_t valid;
	uint64_t sorted;
	std::vector<uint32_t> rowCounts;
	uint32_t rowDataOffset;
};

struct UsEntry {
	uint32_t offset;
	uint32_t length;
	std::string value;
};
struct UsStream
{
	std::vector<uint8_t> data;
	std::vector<UsEntry> entries;
};

struct StringsStream
{
	std::vector<char> data;
};


struct GuidValue
{
	uint32_t Data1;
	uint16_t Data2;
	uint16_t Data3;
	uint8_t  Data4[8];
};


struct GuidEntry
{
	uint32_t index;
	size_t offset;
	GuidValue value;
	std::string formatted;
};

struct GuidStream
{
	std::vector<uint8_t> data;
	std::vector<GuidEntry> guids; //store GUIDs as strings for easier printing
};

struct BlobEntry
{
	uint32_t index; // index into the blob heap (what metadata tables store)
	uint32_t offset; // offset inside blob stream (after length prefix)
	uint32_t length; // decoded compressed length
	std::vector<uint8_t> value; // raw blob bytes
	BlobKind kind = BlobKind::Unknown;
	MethodSignatureInfo methodSigInfo; // only used if kind is MethodSignature

};

struct BlobStream
{
	std::vector<uint8_t> data; 
	std::vector<BlobEntry> entries;
};

struct MethodDefEntry
{
	uint32_t rva; // rva of method body
	uint16_t implFlags;
	uint16_t flags;
	uint32_t nameIndex; // index in #Strings
	uint32_t signatureIndex; //index in #Blob
	uint16_t paramList; // first Param table row for this method
	std::string name; // resolved from #Strings
	BlobEntry signature; // resolved from #Blob
};

struct TypeDefEntry
{
	uint32_t flags;
	uint32_t typeName; // index in #Strings
	uint32_t typeNamespace; // index in #Strings
	uint32_t extends; // coded index
	uint32_t fieldList; // index in field table
	uint32_t methodList; // index in methodDef table
	std::string name; // resolved from #Strings
	std::string nameSpace; // resolved from #Strings
};

struct MemberRefEntry
{
	uint32_t classIndex; // coded index
	uint32_t nameIndex; // index in #Strings
	uint32_t signatureIndex; // index in #Blob
	std::string name; // resolved from #Strings
	BlobEntry signature; // resolved from #Blob
};

struct ModuleEntry
{
	uint16_t generation;   // Generation (always 0 in practice)
	uint32_t name;         // String heap index
	std::string moduleName; // resolved from #Strings
	uint32_t mvid;         // GUID heap index
	std::string mvidString; // resolved from #GUID
	uint32_t encId;        // GUID heap index
	uint32_t encBaseId;    // GUID heap index
};

struct TypeRefEntry
{
	uint32_t resolutionScope;   // raw coded index
	uint32_t name;           // TypeName
	std::string nameType;        // TypeName resolved from #Strings
	uint32_t nameSpace;      // TypeNamespace
	std::string nameNamespace;   // TypeNamespace resolved from #Strings
};

struct ParamEntry
{
	uint16_t flags;
	uint16_t sequence; // 0 = return value, 1 = first arg...
	uint32_t nameIndex;
	std::string name;
};

struct CustomAttributeEntry
{
	uint32_t parent;      // HasCustomAttribute (Coded Index) - The element being decorated
	uint32_t type;        // CustomAttributeType (Coded Index) - The constructor of the attribute
	uint32_t valueIndex;  // Index into #Blob heap - The arguments passed to the attribute
	std::vector<uint8_t> value; // The raw data from the blob
};

struct AssemblyEntry
{
	uint32_t hashAlgId;
	uint16_t majorVersion;
	uint16_t minorVersion;
	uint16_t buildNumber;
	uint16_t revisionNumber;
	uint32_t flags;
	uint32_t publicKeyIndex;     // Index to #Blob
	std::vector<uint8_t> publicKey;
	uint32_t nameIndex;          // Index to #Strings
	std::string name;
	uint32_t cultureIndex;       // Index to #Strings
	std::string culture;
};

struct AssemblyRefEntry
{
	uint16_t majorVersion;
	uint16_t minorVersion;
	uint16_t buildNumber;
	uint16_t revisionNumber;
	uint32_t flags;
	uint32_t publicKeyOrTokenIndex; // Blob
	std::vector<uint8_t> publicKeyOrToken;
	uint32_t nameIndex;             // String
	std::string name;
	uint32_t cultureIndex;          // String
	std::string culture;
	uint32_t hashValueIndex;        // Blob
};

struct FieldEntry
{
	uint16_t flags;
	std::string name;
	uint32_t signatureIndex;
	BlobEntry signature;
};



///////Disassembler


// Flags for Method Headers (from ECMA-335)
enum MethodHeaderFlags {
	CorILMethod_TinyFormat = 0x02,
	CorILMethod_FatFormat = 0x03,
	CorILMethod_MoreSects = 0x08, // Indicates presence of try/catch blocks
	CorILMethod_InitLocals = 0x10  // Variables are zero-initialized
};

struct MethodBody {
	std::vector<uint8_t> iLCode;
	uint32_t maxStack;
	uint32_t localVarSigToken; // Token for the local variables signature
	bool hasExceptionHandlers;
	bool isFat;
	bool isValid = false;
};

struct DecodedInstruction
{
	uint32_t offset;
	uint16_t opCodeValue;   // the HEX ID (e.g., 0x28 for call) <--- NEW
	uint32_t token;         // the metadata token (e.g., 0x06000001) <--- NEW
	std::string opCodeName;
	std::string operandText;
	int length;
};



// control flow analysis
enum class EdgeType // for the future GUI
{
	Normal, // BLACK
	TrueBranch, // GREEN
	FalseBranch, // RED
	LoopBack, // BLUE
	Exception // ORANGE
};

struct BlockEdge
{
	int targetBlockId;  // ID of the target basic block
	EdgeType type;      // For the GUI
};

struct BasicBlock {
	int id;   // Unique identifier for the block
	int startOffset;   // Start offset in the method's IL code
	int endOffset; // End offset in the method's IL code
	std::vector<DecodedInstruction> instructions;  // Instructions within the block
	std::vector<BlockEdge> outgoingEdges; // Edges to successor blocks
	std::vector<int> incomingEdges; // IDs of predecessor blocks
};





// data flow analysis
struct VarName
{
	std::string varCurrentName;
	std::string varOriginalName; // the first name the algorithm created for this variable
};

enum class AccessTypes
{
	Definition, // writing a value
	Usage // reading a value
};

struct VariableAccess
{
	AccessTypes type;
	int offset;
	int blockId;
	VarName name;
};

struct Variable
{
	VarName name;
	std::vector< VariableAccess> def; // definitions (writes)
	std::vector< VariableAccess> use; // usages (reads)
};


// type analysis
struct ResolvedToken 
{
	std::string name;
	std::string fullParentName; // e.g., "System.Console"
	std::string returnType;
	int paramCount = 0;
	bool isMethod = false;
	bool isValid = false;
	bool isField = false;
	bool isStatic = true; //Most metadata doesn't explicitly flag this easily, but we can guess
};