#pragma once

#include "Structs.h"
#include "CliHeaderInfo.h"
#include "MetadataTables.h"
#include <variant>
#include <cstdint>
#include "BlobKind.cpp"
#include <set>



class DotNetLoader
{
private:
	std::vector<SectionInfo> _sections; // stores all sections of the PE
	const StringsStream* _stringsHeap = nullptr;
	const BlobStream* _blobHeap = nullptr;

	//helpers
	static uint32_t readCompressedUInt(const std::vector<uint8_t>& data, size_t& pos);
	inline int getHeapIndexSize(const uint8_t& heapSizesFlag, const char& heapType) const;
	inline int getCodedIndexSize(const std::vector<uint32_t>& rowCounts, const std::vector<int>& targetTables, int tagBits);
	inline int getTableIndexSize(uint32_t rowCount);
	inline uint32_t readIndex(const std::vector<char>& buffer, size_t& offset, int size);
	BlobEntry getBlobAtOffset(const BlobStream& blobStream, uint32_t blobIndex);

public:
	std::vector<TypeDefEntry> _typeDefs;
	std::vector<MethodDefEntry> _methodDefs;
	std::vector<MemberRefEntry> _memberRefs;
	std::vector<FieldEntry> _fieldDefs; 
	std::vector<TypeRefEntry> _typeRefs;
	std::vector<ModuleEntry> _module;
	std::vector<ParamEntry> _param;
	std::vector<CustomAttributeEntry> _customAttribute;
	std::vector<AssemblyEntry> _assembly;
	std::vector<AssemblyRefEntry> _assemblyRef;
	std::vector<uint32_t> _standAloneSigBlobIndices;

	std::set<std::string> getAllRequiredNamespaces() const;

	void setMetadataHeaps(const StringsStream& ss, const BlobStream& bs);
	std::vector<std::string> GetLocalVarTypes(uint32_t localVarSigToken); // for type analysis
	ResolvedToken ResolveToken(uint32_t token);

	std::string FindParentTypeNameForMethod(uint32_t methodRowId);

	BlobEntry& GetFieldSignature(FieldEntry& field);

	std::string TypeSignatureToString(const TypeSignature& ts);

	static PEOffsets getPEOffsets(const std::vector<char>& buffer);
	CliHeaderInfo checkDotNetHeader(const std::vector<char>& buffer);
	void printCliHeader(const std::vector<char>& buffer, const CliHeaderInfo& info);
	uint32_t rvaToFileOffset(uint32_t rva);
	void readSections(const std::vector<char>& buffer, const PEOffsets& offsets);
	MetadataStreamInfo findTablesStream(MetadataHeaderInfo& metadataHeader);
	void analyzeTablesStream(MetadataHeaderInfo& metadataHeader, uint32_t metadataOffset, const std::vector<char>& buffer, MetadataTableInfo& tablesStream);
	CLIHeader readCLIHeader(const std::vector<char>& buffer, uint32_t offset);
	MetadataHeaderInfo readMetadataHeader(const std::vector<char>& buffer, uint32_t metadataOffset);
	void printMetadataHeader(const MetadataHeaderInfo& h); //just for checksss
	void printAllStrings(const StringsStream& strings);

	void printUsStream(UsStream& usStream);

	MetadataStreamInfo readStreams(const MetadataHeaderInfo& metadataHeader, uint32_t metadataOffset, const std::vector<char>& buffer, const std::string streamName);

	void printGuidStream(GuidStream& guidStream);

	void parseBlobStream(BlobStream& blobStream);
	void detectBlobKind(BlobEntry& entry);
	void printBlobStream(const BlobStream& blobStream);

	TypeSignature parseType(const std::vector<uint8_t>& blob, size_t& offset);

	void parseMethodSignature(BlobEntry& entry);;
	// pay attention for using this function you need the field
	// in the struct that contains the data to be called data !!!!!

	/*
	this function reads streams data from metadata (if the data field in the stream struct called data)
	@param out - reference to the generic stream struct to store the read data
	@param metadataHeader - info about the Metadata Header
	@param metadataOffset - offset in file
	@param buffer - reference to a vector containing the binary data of the PE file.
	@param streamName - the stream name to read his data
	@return none
	*/
	template<typename StreamType> 
	void readStreamData(StreamType& out, const MetadataHeaderInfo& metadataHeader, uint32_t metadataOffset, const std::vector<char>& buffer, const std::string& streamName)
	{
		MetadataStreamInfo info;
		try
		{
			info = readStreams(metadataHeader, metadataOffset, buffer, streamName);
		}
		catch (const std::exception& e)
		{
			std::cerr << "Failed to read #Strings stream: " << e.what() << "\n";
			return; // stop, because stream is invalid
		}
		uint32_t fileOffset = info.offset + metadataOffset; // current offset in file

		out.data.resize(info.size); // resize the vector to hold the strings data
		memcpy(out.data.data(), &buffer[fileOffset], info.size); // copy the data

		std::cout << streamName << " stream read: " << info.size << " bytes.\n";
	}

	TypeDefEntry parseTypeDefRow(const std::vector<char>& buffer, size_t& offset, const MetadataTableInfo& tablesInfo, const StringsStream& strings);
	MethodDefEntry parseMethodDefRow(const std::vector<char>& buffer, size_t& offset, const MetadataTableInfo& tablesInfo, const StringsStream& strings, const BlobStream& blob);
	MemberRefEntry parseMemberRefRow(const std::vector<char>& buffer, size_t& offset, const MetadataTableInfo& tablesInfo, const StringsStream& strings, const BlobStream& blob);
	size_t getTableStartOffset(MetadataTable table, const MetadataTableInfo& tablesStream);
	size_t getRowSize(MetadataTable table, const MetadataTableInfo& tablesInfo);
	ModuleEntry parseModuleRow(const std::vector<char>&,size_t offset,const MetadataTableInfo& tablesStream,const StringsStream& stringsStream,const GuidStream& guidStream);
	TypeRefEntry parseTypeRefRow(const std::vector<char>& buffer, size_t& offset, const MetadataTableInfo& tablesInfo, const StringsStream& strings);
	std::string getStringAtOffset(const StringsStream& strings, uint32_t offset);
	ParamEntry parseParamRow(const std::vector<char>& buffer, size_t& offset, const MetadataTableInfo& tablesInfo, const StringsStream& strings);
	CustomAttributeEntry parseCustomAttributeRow(const std::vector<char>& buffer, size_t& offset, const MetadataTableInfo& tablesInfo, const BlobStream& blobStream);
	AssemblyEntry parseAssemblyRow(const std::vector<char>& buffer, size_t& offset, const MetadataTableInfo& tablesInfo, const StringsStream& strings, const BlobStream& blob);
	AssemblyRefEntry parseAssemblyRefRow(const std::vector<char>& buffer, size_t& offset, const MetadataTableInfo& tablesInfo, const StringsStream& strings, const BlobStream& blob);

	FieldEntry parseFieldRow(const std::vector<char>& buffer, size_t& offset, const MetadataTableInfo& tablesInfo, const StringsStream& strings, const BlobStream& blob);
	void parseAllMetadataTables(const std::vector<char>& buffer, const MetadataTableInfo& tablesInfo, const StringsStream& strings, const BlobStream& blob, const GuidStream& guid);
};