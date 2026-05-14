#include "DotNetLoader.h"
#include <iostream>
#include <algorithm>
#include "TypeAnalysis.h"
#include <set>

#define FILE_HEADER_SIZE 20
#define NUMBER_OF_SECTIONS_OFFSET 2
#define SIZE_OF_OPTIONAL_HEADER_OFFSET 16
#define MIN_SIZE_OF_PE_FILE 64
#define PE_32_BIT 0x10B
#define PE_64_BIT 0x20B
#define INITIAL 0
#define FIRST_LETTER_SIGNATURE 'M'
#define SECOND_LETTER_SIGNATURE 'Z'

/*
checks whether the provided buffer contains a .NET exe
and reads the CLI header RVA and size if present
@param buffer - a reference to a vector containing the PE file data
@return CliHeaderInfo containing RVA and size of CLI header - 0 if not .NET
*/
CliHeaderInfo DotNetLoader::checkDotNetHeader(const std::vector<char>& buffer)
{
	CliHeaderInfo info;

	//checking that the file is big enough for reading
    if (buffer.size() < MIN_SIZE_OF_PE_FILE)
    {
        std::cerr << "File too small to be a valid PE.\n";
        return info;
    }

	//check for DOS header signature 'MZ'
	if (buffer[0] != FIRST_LETTER_SIGNATURE || buffer[1] != SECOND_LETTER_SIGNATURE)
	{
		std::cerr << "Not a valid DOS header.\n";
		return info;
	}

	//get PE offsets (NT headers, optional header, section headers)
	PEOffsets offsets = getPEOffsets(buffer);
	if (offsets.e_lfanew == 0)
	{
		std::cerr << "Invalid PE file.\n";
		return info;
	}

	uint16_t magic = *reinterpret_cast<const uint16_t*>(&buffer[offsets.optionalHeaderOffset]);
	size_t dataDirectoryStart = 0;
	if (magic == PE_32_BIT) 
	{
		dataDirectoryStart = offsets.optionalHeaderOffset + 96;
	}
	else if (magic == PE_64_BIT)
	{
		dataDirectoryStart = offsets.optionalHeaderOffset + 112;
	}
	else
	{
		std::cerr << "Unknown PE magic value: 0x" << std::hex << magic << std::dec << "\n";
		return info;
	}
	// Ensure buffer is large enough for 15 directories (CLI header is 15th, index 14)
	if (buffer.size() < dataDirectoryStart + 8 * 15)
	{
		std::cerr << "File too small to contain CLI header info.\n";
		return info;
	}

	//read CLI header RVA and size (DataDirectory[14])
	const uint32_t* dataDirectories = reinterpret_cast<const uint32_t*>(&buffer[dataDirectoryStart]);
	uint32_t cliRVA = dataDirectories[14 * 2];
	uint32_t cliSize = dataDirectories[14 * 2 + 1];

	if (cliRVA == 0 || cliSize == 0)
	{
		std::cerr << "CLI header not found, not a .NET file.\n";
		return info;
	}

	info.setRVA(cliRVA);
	info.setSize(cliSize);
	return info;
}

/*
reads the CLI header from a .NET file and prints its content in hexadecimal format.
@param buffer - reference to a vector containing the binary data of the PE file.
@param info - a reference to information about the CLI header, including its RVA and size.
*/
void DotNetLoader::printCliHeader(const std::vector<char>& buffer, const CliHeaderInfo& info)
{
	if (!info.isDotNet()) {
		std::cerr << "Not a .NET file, cannot read CLI header.\n";
		return;
	}

	//convert CLI header RVA to file offset
	uint32_t offset = rvaToFileOffset(info.getRVA());
	if (buffer.size() < offset + info.getSize()) {
		std::cerr << "File too small, cannot read CLI header.\n";
		return;
	}

	std::cout << "=== CLI Header ===\n"; // just for checkingggg
	for (uint32_t i = 0; i < info.getSize(); i++)
	{
        printf("%02X ", static_cast<unsigned char>(buffer[offset + i]));
		if ((i + 1) % 16 == 0)
		{
			printf("\n");
		}
    }
    printf("\n");
}

/*
converts a Relative Virtual Address (RVA) to a file offset within the PE file.
@param rva - Relative Virtual Address to convert.
@return file offset corresponding to the RVA - 0 if not found
*/
uint32_t DotNetLoader::rvaToFileOffset(uint32_t rva)
{
	if (_sections.empty())
	{
		std::cerr << "No sections loaded.\n";
		return 0;
	}

	for (const auto& s : _sections)
	{
		if (rva >= s.virtualAddress && rva < s.virtualAddress + s.virtualSize)
		{
			//calculate file offset from RVA using section info
			return (rva - s.virtualAddress) + s.pointerToRawData;
		}
	}

	const auto& firstSection = _sections[0];
	if (rva < firstSection.virtualAddress)
	{
		return rva;
	}

	std::cerr << "RVA 0x" << std::hex << rva << " not found in any section\n";
	return rva;
}

/*
helper function to read CLI header from buffer at given file offset
@param buffer - reference to a vector containing the binary data of the PE file.
@param offset - the offset of the file
@return CLIHeader struct containing the CLI data
*/
CLIHeader DotNetLoader::readCLIHeader(const std::vector<char>& buffer, uint32_t offset)
{
	CLIHeader header = { 0 };
	if (buffer.size() < offset + sizeof(CLIHeader))
	{
		std::cerr << "Buffer too small to read CLI header.\n";
		return header;
	}

	header.cliHeaderSize = *reinterpret_cast<const uint32_t*>(&buffer[offset]);
	header.majorRuntimeVersion = *reinterpret_cast<const uint16_t*>(&buffer[offset + 4]);
	header.minorRuntimeVersion = *reinterpret_cast<const uint16_t*>(&buffer[offset + 6]);
	header.metadataRVA = *reinterpret_cast<const uint32_t*>(&buffer[offset + 8]);
	header.metadataSize = *reinterpret_cast<const uint32_t*>(&buffer[offset + 12]);
	header.flags = *reinterpret_cast<const uint32_t*>(&buffer[offset + 16]);
	header.entryPointToken = *reinterpret_cast<const uint32_t*>(&buffer[offset + 20]);
	header.resourcesRVA = *reinterpret_cast<const uint32_t*>(&buffer[offset + 24]);
	header.resourcesSize = *reinterpret_cast<const uint32_t*>(&buffer[offset + 28]);
	header.strongNameSignatureRVA = *reinterpret_cast<const uint32_t*>(&buffer[offset + 32]);
	header.strongNameSignatureSize = *reinterpret_cast<const uint32_t*>(&buffer[offset + 36]);

	return header;
}

/*
parses the .NET metadata root and it's associated stream headers
@param buffer - reference to a vector containing the binary data of the PE file.
@param offset - the offset of the file
@return a structure containing the metadata root info and stream list
*/
MetadataHeaderInfo DotNetLoader::readMetadataHeader(const std::vector<char>& buffer, uint32_t metadataOffset)
{
	MetadataHeaderInfo header = { 0 };

	if (buffer.size() < metadataOffset + 16)
	{
		std::cerr << "Buffer too small to read metadata root header.\n";
		return header;
	}

	// Read fixed-size fields
	header.signature = *reinterpret_cast<const uint32_t*>(&buffer[metadataOffset]);
	header.majorVersion = *reinterpret_cast<const uint16_t*>(&buffer[metadataOffset + 4]);
	header.minorVersion = *reinterpret_cast<const uint16_t*>(&buffer[metadataOffset + 6]);
	header.reserved = *reinterpret_cast<const uint32_t*>(&buffer[metadataOffset + 8]);
	header.versionLength = *reinterpret_cast<const uint32_t*>(&buffer[metadataOffset + 12]);

	// Read version string (ASCII) - padded to 4 bytes
	uint32_t versionStringOffset = metadataOffset + 16;
	if (versionStringOffset + header.versionLength > buffer.size())
	{
		std::cerr << "Version string exceeds buffer size, truncating.\n";
		header.versionLength = static_cast<uint32_t>(buffer.size() - versionStringOffset);
	}

	header.versionString = std::string(&buffer[versionStringOffset], header.versionLength);
	// Remove nulls
	header.versionString.erase(std::find(header.versionString.begin(), header.versionString.end(), '\0'), header.versionString.end());

	// Read flags and streams count (after padding to 4-byte boundary)
	uint32_t alignedOffset = versionStringOffset + ((header.versionLength + 3) & ~3); // forces the result to be divisible by 4 - It rounds the version string length up to the next multiple of 4.
	if (alignedOffset + 4 > buffer.size())
	{
		std::cerr << "Buffer too small for flags and streams count.\n";
		return header;
	}
	header.flags = *reinterpret_cast<const uint16_t*>(&buffer[alignedOffset]);
	header.streamsCount = *reinterpret_cast<const uint16_t*>(&buffer[alignedOffset + 2]);


	//reading stream headers
	uint32_t streamHeaderOffset = alignedOffset + 4;
	for (int i = 0; i < header.streamsCount; i++)
	{
		if (buffer.size() < streamHeaderOffset + 8)
		{
			std::cerr << "Buffer too small for stream header.\n";
			break;
		}

		MetadataStreamInfo stream{};
		stream.offset = *reinterpret_cast<const uint32_t*>(&buffer[streamHeaderOffset]);
		stream.size = *reinterpret_cast<const uint32_t*>(&buffer[streamHeaderOffset + 4]);

		// reading stream name (null-terminated, padded to 4-byte boundary)
		uint32_t nameOffset = streamHeaderOffset + 8;
		std::string name;
		while (nameOffset < buffer.size() && buffer[nameOffset] != '\0')
		{
			name.push_back(buffer[nameOffset++]);
		}
		stream.name = name;

		// align to 4-byte boundry for next stream header
		streamHeaderOffset = nameOffset + 1; // skip null terminator
		while (streamHeaderOffset % 4 != 0) //align to 32 bit
		{
			streamHeaderOffset++;
		}

		if (stream.offset + stream.size > buffer.size())
		{
			std::cerr << "Stream '" << stream.name << "' extends past buffer, ignoring.\n";
			continue;
		}

		header.streams.push_back(stream);
	}

	return header;
}

/*
FOR TESTING: prints the metadata root stream information
@param h the metadata header of the file
@return none
*/
void DotNetLoader::printMetadataHeader(const MetadataHeaderInfo& h)
{
	std::cout << "==== Metadata Header ====\n";

	std::cout << "Signature: 0x" << std::hex << h.signature << std::dec << "\n";
	std::cout << "Version: " << h.majorVersion << "." << h.minorVersion << "\n";

	if (!h.versionString.empty())
		std::cout << "Version String: " << h.versionString << "\n";
	else
		std::cout << "Version String: <empty>\n";

	std::cout << "Flags: 0x" << std::hex << h.flags << std::dec << "\n";
	std::cout << "Streams Count: " << h.streamsCount << "\n\n";

	if (h.streamsCount == 0 || h.streams.empty())
	{
		std::cout << "No streams found.\n";
		return;
	}

	for (size_t i = 0; i < h.streams.size(); i++)
	{
		const auto& s = h.streams[i];
		std::cout << "--- Stream " << i << " ---\n";

		if (!s.name.empty())
			std::cout << "Name: " << s.name << "\n";
		else
			std::cout << "Name: <unnamed>\n";

		std::cout << "Offset: 0x" << std::hex << s.offset << std::dec << "\n";
		std::cout << "Size: " << s.size << "\n\n";
	}
}


/*
reads an index (2 or 4 bytes) from the metadata buffer
@param buffer - reference to a vector containing the binary data of the PE file.
@param offset - the offset of the file
@param size the size to read either 2 or 4
@return the decoded index value
*/
inline uint32_t DotNetLoader::readIndex(const std::vector<char>& buffer, size_t& offset, int size)
{
	uint32_t value = 0;
	value = (size == 2)? *reinterpret_cast<const uint16_t*>(&buffer[offset]) : *reinterpret_cast<const uint32_t*>(&buffer[offset]);
	offset += size;
	return value;
}

/*
setting the blob and strings streams
@param ss - strings stream
@param bs - blob stream
@return none
*/
void DotNetLoader::setMetadataHeaps(const StringsStream& ss, const BlobStream& bs)
{
	_stringsHeap = &ss; // Store the memory address of the existing heap
	_blobHeap = &bs;    // Store the memory address of the existing heap
}

/*
retrieves the key PE offsets from the buffer
@param buffer - a reference to the vector containing the PE file data
@return PEOffsets struct with calculated offsets
*/
PEOffsets DotNetLoader::getPEOffsets(const std::vector<char>& buffer)
{
	PEOffsets offsets = {0};

	// Read e_lfanew from DOS header
	offsets.e_lfanew = *reinterpret_cast<const uint32_t*>(&buffer[60]);

	if (buffer.size() < offsets.e_lfanew + 4) //PE signature is 4 bytes long
	{
		std::cerr << "File too small to contain NT headers.\n";
		return offsets;
	}

	//check for PE signature - "PE\0\0"
	if (buffer[offsets.e_lfanew + 0] != 'P' || buffer[offsets.e_lfanew + 1] != 'E' ||
		buffer[offsets.e_lfanew + 2] != 0 || buffer[offsets.e_lfanew + 3] != 0)
	{
		std::cerr << "Not a valid PE signature.\n";
		return offsets;
	}

	// Calculate offsets within the PE
	offsets.fileHeaderOffset = offsets.e_lfanew + 4;
	offsets.numberOfSections = *reinterpret_cast<const uint16_t*>(&buffer[offsets.fileHeaderOffset + NUMBER_OF_SECTIONS_OFFSET]);
	offsets.sizeOfOptionalHeader = *reinterpret_cast<const uint16_t*>(&buffer[offsets.fileHeaderOffset + SIZE_OF_OPTIONAL_HEADER_OFFSET]);
	offsets.optionalHeaderOffset = offsets.fileHeaderOffset + FILE_HEADER_SIZE;
	offsets.sectionHeadersOffset = offsets.fileHeaderOffset + FILE_HEADER_SIZE + offsets.sizeOfOptionalHeader;
	return offsets;
}

/*
reads all section headers from the PE file and stores them in vector
@param buffer - a reference to the vector containing the PE file data
@param offsets - a reference to a PEOffsets struct containing section header locations
*/
void DotNetLoader::readSections(const std::vector<char>& buffer, const PEOffsets& offsets)
{
	_sections.clear();

	for (int i = 0; i < offsets.numberOfSections; i++)
	{
		//reading section header
		const SectionHeader* sh = reinterpret_cast<const SectionHeader*>(&buffer[offsets.sectionHeadersOffset + i * sizeof(SectionHeader)]);
		SectionInfo s;

		//convert section name (char[8]) to std::string
		size_t len = std::find(sh->Name, sh->Name + 8, '\0') - sh->Name;
		s.name = std::string(sh->Name, len);

		s.virtualAddress = sh->VirtualAddress;
		s.virtualSize = sh->VirtualSize;
		s.pointerToRawData = sh->PointerToRawData;
		s.sizeOfRawData = sh->SizeOfRawData;

		_sections.push_back(s); //storing section
		std::cout << "Section: " << s.name << " VA=0x" << std::hex << s.virtualAddress << " Size=0x" << s.virtualSize << " Raw=0x" << s.pointerToRawData << " RawSize=0x" << s.sizeOfRawData << std::dec << "\n"; // for checking
	}
}

/*
* find the Tables Stream 
* @param metadataHeader 
* @return the Tables Stream offset
*/
MetadataStreamInfo DotNetLoader::findTablesStream(MetadataHeaderInfo& metadataHeader)
{
	MetadataStreamInfo tablesStream{};
	bool isFound = false;
	for (auto& stream : metadataHeader.streams) // go over all the streams
	{
		if (stream.name == "#~" || stream.name == "#-") // find the tables stream
		{
			tablesStream = stream; // save and exit 
			isFound = true;
			break;
		}
	}
	if (!isFound)
	{
		std::cerr << "No #~ or #- stream found  this assembly has no metadata tables.\n";
		return tablesStream;
	}
	
	std::cout << "Tables stream found: " << tablesStream.name << " at offset " << std::hex << tablesStream.offset << "\n";
	return tablesStream;
}



/*
* analyze the Tables Stream
* @param MetadataHeaderInfo - info about the Metadata Header
* @param metadataOffset - offset in file
* @return vector with row counts for each table
*/
void DotNetLoader::analyzeTablesStream(MetadataHeaderInfo& metadataHeader, uint32_t metadataOffset, const std::vector<char>& buffer, MetadataTableInfo& tablesStreamInfo)
{
	tablesStreamInfo.rowCounts.assign(45, 0);
	MetadataStreamInfo tablesStream = findTablesStream(metadataHeader); // get the table stream info
	if (tablesStream.size == 0) // not found
	{
		throw std::runtime_error("#~ stream not found");
	}
	
	uint32_t tablesOffset = tablesStream.offset + metadataOffset;

	if (tablesOffset +24 > buffer.size())
	{
		throw std::runtime_error("Tables stream header out of buffer");
	}

	// #~ header
	memcpy(&tablesStreamInfo.reserved, &buffer[tablesOffset + 0], sizeof(uint32_t));
	tablesStreamInfo.majorVersion = buffer[tablesOffset + 4];
	tablesStreamInfo.minorVersion = buffer[tablesOffset + 5];
	tablesStreamInfo.heapSizes = buffer[tablesOffset + 6];
	tablesStreamInfo.reserved2 = buffer[tablesOffset + 7];
	memcpy(&tablesStreamInfo.valid, &buffer[tablesOffset + 8], sizeof(uint64_t));
	memcpy(&tablesStreamInfo.sorted, &buffer[tablesOffset + 16], sizeof(uint64_t));

	std::cout << "Reserved: " << (uint32_t)tablesStreamInfo.reserved << "\n";
	std::cout << "Major Version: " << (uint32_t)tablesStreamInfo.majorVersion << "\n";
	std::cout << "Minor Version: " << (uint32_t)tablesStreamInfo.minorVersion << "\n";
	std::cout << "Heap Sizes: " << (uint32_t)tablesStreamInfo.heapSizes << "\n";
	std::cout << "Reserved2: " << (uint32_t)tablesStreamInfo.reserved2 << "\n";
	std::cout << "Valid Mask: 0x" << std::hex << tablesStreamInfo.valid << std::dec << "\n";
	std::cout << "Sorted Mask: 0x" << std::hex << tablesStreamInfo.sorted << std::dec << "\n";

	// row counts
	uint32_t currentOffset = tablesOffset + 24; // start of row counts
	for (int i = 0; i < 45; i++)
	{
		if (tablesStreamInfo.valid & (1ULL << i))
		{
			if (currentOffset + 4 > buffer.size()) 
			{
				throw std::runtime_error("Invalid metadata table row count");
			}

			uint32_t rowCount;
			memcpy(&rowCount, &buffer[currentOffset], sizeof(uint32_t));
			tablesStreamInfo.rowCounts[i] = rowCount;
			std::cout << "Table number: " << i << " Row Count: " << rowCount << "\n";
			currentOffset += 4;
		}
	}
	tablesStreamInfo.rowDataOffset = currentOffset; // First byte of actual table rows
}

/*
* this func gets the string and offset in the #Strings stream and get out from the string 
* @param strings - reference to a StringsStream struct containing the string data.
* @param offset - the offset in the strings stream
* @return the extracted string
*/
std::string DotNetLoader::getStringAtOffset(const StringsStream& strings, uint32_t offset)
{
	if (offset >= strings.data.size()) 
	{
		return ""; 
	}

	std::string result;
	for (uint32_t i = offset; i < strings.data.size() && strings.data[i] != '\0'; i++) 
	{
		result += strings.data[i];
	}
	return result;
}


/*
getting the blob bytes at a certain offset
@param blobStream a structure containing the blob value
@param blobIndex the index of the blob in the file
@return a structure containing the blob information
*/
BlobEntry DotNetLoader::getBlobAtOffset(const BlobStream& blobStream, uint32_t blobIndex)
{
	// Blob index 0 is null
	if (blobIndex == 0) return {};
	if (blobIndex >= blobStream.data.size()) return {};

	// read compressed length
	size_t offset = blobIndex;
	uint32_t length = readCompressedUInt(blobStream.data, offset);
	if (blobIndex + length > blobStream.data.size()) return {};

	BlobEntry entry{};
	entry.index = blobIndex;
	entry.offset = static_cast<uint32_t>(offset);
	entry.length = length;
	entry.value.assign(blobStream.data.begin() + offset, blobStream.data.begin() + offset + length);
	return entry;
}

/*
* this func prints all strings in the #Strings stream
* @param strings - reference to a StringsStream struct containing the string data.
* @return none -> void
*/
void DotNetLoader::printAllStrings(const StringsStream& strings)
{
	uint32_t offset = 0;
	while (offset < strings.data.size()) 
	{
		std::string s = getStringAtOffset(strings, offset);
		if (!s.empty()) {
			std::cout << "Offset 0x" << std::hex << offset << ": " << s << std::dec << "\n";
		}
		offset += s.size() + 1;
	}
}

/*
* this func reads a compressed unsigned integer from the data at the given position
* @param data - reference to a vector containing the binary data.
* @param pos - reference to the current position in the data vector, will be updated after reading
* @return the read unsigned integer
*/
uint32_t DotNetLoader::readCompressedUInt(const std::vector<uint8_t>& data, size_t& pos)
{
	uint8_t b0 = data[pos];

	// 1-byte integer: 0vvvvvvv
	if ((b0 & 0x80) == 0) {
		pos += 1;
		return b0;
	}

	// 2-byte integer: 10vvvvvv vvvvvvvv
	if ((b0 & 0xC0) == 0x80) {
		uint8_t b1 = data[pos + 1];
		uint32_t value = ((b0 & 0x3F) << 8) | b1;
		pos += 2;
		return value;
	}

	// 4-byte integer: 110vvvvv vvvvvvvv vvvvvvvv vvvvvvvv
	uint8_t b1 = data[pos + 1];
	uint8_t b2 = data[pos + 2];
	uint8_t b3 = data[pos + 3];

	uint32_t value =
		((b0 & 0x1F) << 24) |
		(b1 << 16) |
		(b2 << 8) |
		b3;

	pos += 4;
	return value;
}


/*
* this func prints all entries in the #US stream
* @param usStream - reference to a UsStream struct containing the #US data.
* @return none -> void
*/
void DotNetLoader::printUsStream(UsStream& usStream)
{
	const auto& data = usStream.data;

	if (data.empty()) {
		std::cout << "#US stream is empty.\n";
		return;
	}

	size_t pos = 0;
	int index = 0;

	while (pos < data.size())
	{
		UsEntry entry{};
		size_t entryStart = pos;

		uint32_t length = readCompressedUInt(data, pos);

		if (pos + length > data.size()) {
			std::cout << "Invalid entry at offset " << entryStart << "\n";
			break;
		}

		// Convert UTF-16LE  UTF-8 for display
		std::string utf8;
		for (size_t i = 0; i + 1 < length; i += 2) // each UTF-16 character is 2 bytes
		{
			uint16_t ch = data[pos + i] | (data[pos + i + 1] << 8); // little-endian

			if (ch < 0x80) { // single-byte UTF-8
				utf8.push_back((char)ch); 
			}
			else {
				utf8.push_back(0xE0 | ((ch >> 12) & 0x0F)); 
				utf8.push_back(0x80 | ((ch >> 6) & 0x3F));  
				utf8.push_back(0x80 | (ch & 0x3F)); 
			}
		}

		pos += length;


		entry.length = length;
		entry.offset = static_cast<uint32_t>(entryStart);
		entry.value = utf8; // store the UTF-8 string

		std::cout << "Offset: " << entry.offset;
		std::cout << " Length: " << entry.length;
		std::cout << " Value: \"" << entry.value << "\"\n \n";
		
		usStream.entries.push_back(entry);
	}
}

/*
this function reads the given stream from the metadata
@param metadataHeader - info about the Metadata Header
@param metadataOffset - offset in file
@param buffer - reference to a vector containing the binary data of the PE file.
@param streamName - the stream name
@return none 
*/
MetadataStreamInfo DotNetLoader::readStreams(const MetadataHeaderInfo& metadataHeader, uint32_t metadataOffset, const std::vector<char>& buffer, const std::string streamName)
{
	MetadataStreamInfo streamInfo{};
	bool isFound = false;
	for (const auto& stream : metadataHeader.streams) // go over all the streams
	{
		if (stream.name == streamName) // find the strings stream
		{
			streamInfo = stream; // save and exit 
			isFound = true;
			break;
		}
	}

	if (!isFound)
	{
		std::cerr << "No " << streamName << " stream found.\n";
		throw std::runtime_error("Stream not found: " + streamName);
	}

	uint32_t fileOffset = streamInfo.offset + metadataOffset; // current offset in file

	if (fileOffset + streamInfo.size > buffer.size()) // check if the size not extends from buffer size
	{
		throw std::out_of_range("Stream '" + streamName + "' extends beyond buffer size");
	}

	return streamInfo;
}

/*
* this func prints all entries in the #GUID stream
* @param guidStream - reference to a GuidStream struct containing the #GUID data.
* @return none -> void
*/
void DotNetLoader::printGuidStream(GuidStream& guidStream)
{
	const auto& data = guidStream.data;

	if (data.empty())
	{
		std::cout << "#GUID stream is empty.\n";
		return;
	}

	if (data.size() % 16 != 0) // GUIDs are 16 bytes each
	{
		std::cout << "#GUID stream size is invalid: not divisible by 16.\n";
		return;
	}

	size_t count = data.size() / 16; // number of GUID entries
	std::cout << "#GUID stream contains " << count << " GUID entries.\n";

	GuidEntry entry{};
	GuidValue value{};

	for (size_t i = 0; i < count; i++)
	{
		size_t offset = i * 16; // offset of the current GUID

		// Extract the GUID bytes
		const uint8_t* g = &data[offset];

		// Format as standard GUID string
		char buffer[64];
		snprintf(buffer, sizeof(buffer),
			"{%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
			g[3], g[2], g[1], g[0],   // Data1 (DWORD, LE)
			g[5], g[4],               // Data2 (WORD, LE)
			g[7], g[6],               // Data3 (WORD, LE)
			g[8], g[9],               // Data4[0..1]
			g[10], g[11], g[12], g[13], g[14], g[15] // Data4[2..7]
		);

		// SAVE DATA IN STRUCT
		value.Data1 = (g[3] << 24) | (g[2] << 16) | (g[1] << 8) | g[0];
		value.Data2 = (g[5] << 8) | g[4];
		value.Data3 = (g[7] << 8) | g[6];
		memcpy(value.Data4, &g[8], 8);

		entry.index = static_cast<uint32_t>(i);
		entry.offset = offset;
		entry.value = value;
		entry.formatted = buffer;

		// Print the GUID
		std::cout << "GUID #" << i
			<< " | Offset: " << offset
			<< " | Value: " << buffer
			<< "\n";

		guidStream.guids.push_back(entry);
	}
}

/*
* this func parses all entries in the #Blob stream
* @param blobStream - reference to a BlobStream struct containing the #Blob data.
* @return none -> void
*/
void DotNetLoader::parseBlobStream(BlobStream& blobStream)
{
	const auto& data = blobStream.data;
	blobStream.entries.clear();

	if (data.empty())
		return;

	size_t pos = 0;
	uint32_t index = 0;

	while (pos < data.size())
	{
		size_t blobOffset = pos;

		// Read compressed length
		uint32_t length = readCompressedUInt(data, pos);

		if (pos + length > data.size())
		{
			std::cerr << "Invalid blob length at offset " << blobOffset << "\n";
			break;
		}

		BlobEntry entry{};
		entry.index = index++;
		entry.offset = blobOffset;
		entry.length = length;
		entry.value.assign(data.begin() + pos, data.begin() + pos + length);
		detectBlobKind(entry);
		blobStream.entries.push_back(std::move(entry));

		pos += length;
	}

	std::cout << "Parsed " << blobStream.entries.size() << " blob entries.\n";
}

/*
* this func detects the kind of a blob entry based on its content
* @param entry - reference to a BlobEntry struct to analyze and set its kind.
* @return none -> void
*/
void DotNetLoader::detectBlobKind(BlobEntry& entry)
{
	entry.kind = BlobKind::Unknown;

	if (entry.value.empty())
	{
		return;
	}

	// Check for Custom Attribute (Heuristic: Starts with Prolog 01 00)
	if (entry.value.size() >= 2 && entry.value[0] == 0x01 && entry.value[1] == 0x00)
	{
		entry.kind = BlobKind::CustomAttribute;
		return;
	}

	uint8_t header = entry.value[0];

	// Mask HASTHIS (0x20) and EXPLICITTHIS (0x40) to get the actual calling convention
	// This fixes the detection for instance methods (which start with 0x20)
	uint8_t callingConvention = header & 0x1F;

	switch (callingConvention)
	{
	case 0x00: // DEFAULT
	case 0x01: // C
	case 0x02: // STDCALL
	case 0x03: // THISCALL
	case 0x04: // FASTCALL
	case 0x05: // VARARG
		entry.kind = BlobKind::MethodSignature;
		parseMethodSignature(entry); // Parse parameters and return type
		return;

	case 0x06: // FIELD
		entry.kind = BlobKind::FieldSignature;
		return;

	case 0x07: // LOCAL_SIG
		entry.kind = BlobKind::LocalVarSignature;
		return;

	case 0x08: // PROPERTY
		entry.kind = BlobKind::PropertySignature;
		return;
	}

	// Check for specific headers that are not affected by the mask above
	switch (header)
	{
	case 0x0A: // GENERICINST
		entry.kind = BlobKind::TypeSpecSignature;
		return;

	case 0x0E: // MARSHAL
		entry.kind = BlobKind::MarshalDescriptor;
		return;

	case 0x0F: // PERMISSION
		entry.kind = BlobKind::PermissionSet;
		return;

		// Constants
	case 0x10: entry.kind = BlobKind::ConstantBoolean; return;
	case 0x11: entry.kind = BlobKind::ConstantChar; return;
	case 0x12: entry.kind = BlobKind::ConstantI4; return;
	case 0x13: entry.kind = BlobKind::ConstantI8; return;
	case 0x14: entry.kind = BlobKind::ConstantR4; return;
	case 0x15: entry.kind = BlobKind::ConstantR8; return;
	case 0x16: entry.kind = BlobKind::ConstantString; return;
	case 0x17: entry.kind = BlobKind::ConstantNull; return;

	default:
		entry.kind = BlobKind::Unknown;
		return;
	}
}

/*
* this func parses a method signature blob entry - Method signature format (ECMA-335):
*	[CallingConvention][ParamCount][ReturnType][ParamTypes...]
* @param entry - reference to a BlobEntry struct to analyze.
* @return none -> void
* 
*/
void DotNetLoader::parseMethodSignature(BlobEntry& entry)
{
	entry.methodSigInfo = MethodSignatureInfo{};

	if (entry.value.size() < 2)
	{
		return;
	}

	size_t offset = 0;

	// Calling convention
	entry.methodSigInfo.callingConvention = entry.value[offset++];

	// Parameter count 
	if (offset >= entry.value.size()) return;
	entry.methodSigInfo.paramCount = readCompressedUInt(entry.value, offset);

	// Safety sanity check: If param count is huge relative to blob size, it's likely garbage data
	if (entry.methodSigInfo.paramCount > 1000)
	{
		entry.methodSigInfo.paramCount = 0;
		return;
	}

	// Return type
	entry.methodSigInfo.returnType = parseType(entry.value, offset);

	// Parameters
	for (uint32_t i = 0; i < entry.methodSigInfo.paramCount; i++)
	{
		// CRITICAL FIX: Stop loop if we reached end of blob
		if (offset >= entry.value.size())
		{
			break;
		}
		entry.methodSigInfo.parameterTypes.push_back(parseType(entry.value, offset));
	}
}


/*
* this func prints all entries in the #Blob stream
* @param blobStream - reference to a BlobStream struct containing the #Blob data.
* @return none -> void
*/
void DotNetLoader::printBlobStream(const BlobStream& blobStream)
{
	if (blobStream.entries.empty())
	{
		std::cout << "#Blob stream has no entries.\n";
		return;
	}

	std::cout << "#Blob stream contains " << blobStream.entries.size() << " entries.\n";

	for (const auto& e : blobStream.entries)
	{
		std::cout << "Blob #" << e.index
			<< " | Offset: " << e.offset
			<< " | Length: " << e.length
			<< " | Kind: " << blobKindToString(e.kind)
			<< " | Data: ";

		// Print first 32 bytes max
		for (size_t i = 0; i < e.value.size() && i < 32; i++)
			std::cout << std::hex << std::uppercase
			<< (int)e.value[i] << " ";

		if (e.value.size() > 32)
			std::cout << "...";

		std::cout << std::dec << "\n";
	}
}

/*
* this func parses a type signature from a blob at the given offset
* @param blob - reference to a vector containing the binary data.
* @param offset - reference to the current position in the blob vector, will be updated after reading
* @return the parsed TypeSignature struct
*/
TypeSignature DotNetLoader::parseType(const std::vector<uint8_t>& blob, size_t& offset)
{
	TypeSignature sig{};
	sig.type = ElementType::UNKNOWN;

	// CRITICAL FIX: Check bounds immediately before reading anything
	if (offset >= blob.size())
	{
		return sig;
	}

	sig.type = static_cast<ElementType>(blob[offset++]);

	switch (sig.type)
	{
	case ElementType::END:
	case ElementType::VOID:
	case ElementType::BOOLEAN:
	case ElementType::CHAR:
	case ElementType::I1:
	case ElementType::U1:
	case ElementType::I2:
	case ElementType::U2:
	case ElementType::I4:
	case ElementType::U4:
	case ElementType::I8:
	case ElementType::U8:
	case ElementType::R4:
	case ElementType::R8:
	case ElementType::STRING:
	case ElementType::OBJECT:
	case ElementType::I:
	case ElementType::U:
	case ElementType::TYPEDBYREF:
		return sig;

	case ElementType::CLASS:
	case ElementType::VALUETYPE:
		sig.typeDefOrRef = readCompressedUInt(blob, offset);
		break;

	case ElementType::PTR:
	case ElementType::BYREF:
	case ElementType::SZARRAY:
	{
		// Recursion guard: Ensure we have data left before recursing
		if (offset < blob.size())
		{
			sig.innerType = std::make_unique<TypeSignature>(parseType(blob, offset));

			// If inner parsing failed or hit EOF, treat this as valid but incomplete
			if (sig.innerType->type == ElementType::UNKNOWN && sig.isArray)
			{
				// Handle specific edge case if needed
			}
		}
		sig.isArray = (sig.type == ElementType::SZARRAY);
		return sig;
	}

	case ElementType::ARRAY:
	{
		sig.isArray = true;
		if (offset < blob.size())
			sig.innerType = std::make_unique<TypeSignature>(parseType(blob, offset));

		sig.arrayRank = readCompressedUInt(blob, offset);

		// Safety check for huge rank
		if (sig.arrayRank > 32) sig.arrayRank = 0;

		uint32_t numSizes = readCompressedUInt(blob, offset);
		if (numSizes > 256) numSizes = 0; // Safety limit
		for (uint32_t i = 0; i < numSizes; i++)
		{
			sig.arraySizes.push_back(readCompressedUInt(blob, offset));
		}

		uint32_t numLower = readCompressedUInt(blob, offset);
		if (numLower > 256) numLower = 0; // Safety limit
		for (uint32_t i = 0; i < numLower; i++)
		{
			sig.arrayLowerBounds.push_back(readCompressedUInt(blob, offset));
		}
		return sig;
	}

	case ElementType::GENERICINST:
	{
		if (offset < blob.size())
		{
			ElementType base = static_cast<ElementType>(blob[offset++]);
			sig.isValueTypeGeneric = (base == ElementType::VALUETYPE);
		}
		sig.genericType = readCompressedUInt(blob, offset);
		uint32_t argc = readCompressedUInt(blob, offset);

		// Safety limit for generic arguments
		if (argc > 128) argc = 0;

		for (uint32_t i = 0; i < argc; i++)
		{
			sig.genericArgs.push_back(parseType(blob, offset));
		}
		return sig;
	}

	case ElementType::VAR:
	case ElementType::MVAR:
		sig.number = readCompressedUInt(blob, offset);
		return sig;

	case ElementType::CMOD_REQD:
	case ElementType::CMOD_OPT:
		readCompressedUInt(blob, offset); // Skip modifier token
		if (offset < blob.size())
			sig.innerType = std::make_unique<TypeSignature>(parseType(blob, offset));
		return sig;

	default:
		sig.type = ElementType::UNKNOWN;
		return sig;
	}
	return sig;
}



/*
getting size (in bytes) of a heap index (strings, blob, guid)
@param heapSizesFlag - byte from #~ stream header: bit0 = small string? bit1 = guid? bit2 = blob?
@param heapType - the type of the heap (strings, blob, guid)
@return size (in bytes) of a heap index
*/
inline int DotNetLoader::getHeapIndexSize(const uint8_t& heapSizesFlag, const char& heapType) const
{
	switch (heapType)
	{
	case 's':
		return (heapSizesFlag & 0x01) ? 4 : 2; //string large
		break;
	case 'g':
		return (heapSizesFlag & 0x02) ? 4 : 2; //guid large
		break;
	case 'b':
		return (heapSizesFlag & 0x04) ? 4 : 2; //blob large
		break;
	}
	return 2;
}


/*
A coded index is a compressed metadata reference that can point to multiple different tables (for example, TypeDefOrRef can reference TypeDef, TypeRef, or TypeSpec).
It stores two things in one number:
Tag bits  indicate which table is referenced.
Row index  the row in that table.
If the combined encoded value fits in 16 bits, the coded index uses 2 bytes. Otherwise, it uses 4 bytes.

@param rowCounts - a vector where rowCounts[i] contains the number of rows in metadata table i.
@param targetTables - a list of metadata tables that this coded index may refer to. For example, TypeDefOrRef uses {TypeDefTable, TypeRefTable, TypeSpecTable}.
@param tagBits - the number of low bits used to encode the table tag. Example: TypeDefOrRef uses 2 tag bits.
@return the size of the coded index in bytes: either 2 (small) or 4 (large).
*/
inline int DotNetLoader::getCodedIndexSize(
	const std::vector<uint32_t>& rowCounts,
	const std::vector<int>& targetTables,
	int tagBits
)
{
	uint32_t maxRows = 0;
	for (int t : targetTables)
	{
		maxRows = std::max(maxRows, rowCounts[t]);
	}

	uint32_t indexBits = 16 - tagBits;

	return (maxRows >= (1u << indexBits)) ? 4 : 2;
}

/*
getting a table's index size
@param rowCount the amount of rows of the table
@return 2 or 4 bytes
*/
inline int DotNetLoader::getTableIndexSize(uint32_t rowCount)
{
	return (rowCount < 0x10000) ? 2 : 4;
}

/*
parses a single row from the TypeDef table
@param buffer - reference to a vector containing the binary data of the PE file.
@param offset - the offset of the file
@param tablesInfo - the information about the tables
@param strings - the strings found in the file
@return a struct containing resolved names and raw metadata values
*/
TypeDefEntry DotNetLoader::parseTypeDefRow(const std::vector<char>& buffer, size_t& offset, const MetadataTableInfo& tablesInfo, const StringsStream& strings)
{
	// TypeDef table has 5 columns according to ECMA-335:
	// Flags (4 bytes), TypeName (String index), TypeNamespace (String index),
	// Extends (Coded index), FieldList (index), MethodList (index)
	TypeDefEntry entry{};
	// flags: 4 bytes
	if (offset + 4 > buffer.size()) return entry;
	entry.flags = readIndex(buffer, offset, 4);

	// read TypeName (#Strings)
	int indexSize = getHeapIndexSize(tablesInfo.heapSizes, 's'); // 'String' heap flag
	entry.typeName = readIndex(buffer, offset, indexSize);
	entry.name = getStringAtOffset(strings, entry.typeName);
	
	// read TypeNamespace (#Strings)
	entry.typeNamespace = readIndex(buffer, offset, indexSize);
	entry.nameSpace = getStringAtOffset(strings, entry.typeNamespace);

	// Extends (TypeDefOrRef coded index)
	indexSize = getCodedIndexSize(tablesInfo.rowCounts, { (int)MetadataTable::TypeDef, (int)MetadataTable::TypeRef, (int)MetadataTable::TypeSpec }, 2);
	entry.extends = readIndex(buffer, offset, indexSize);

	// read fieldList
	indexSize = getTableIndexSize(tablesInfo.rowCounts[(int)MetadataTable::Field]);
	entry.fieldList = readIndex(buffer, offset, indexSize);

	// read methodList
	indexSize = getTableIndexSize(tablesInfo.rowCounts[(int)MetadataTable::MethodDef]);
	entry.methodList = readIndex(buffer, offset, indexSize);
	return entry;
}

/*
parses a single row from the MethodDef table
@param buffer - reference to a vector containing the binary data of the PE file.
@param offset - the offset of the file
@param tablesInfo - the information about the tables
@param strings - the strings found in the file
@param blob - the blob of the file
@return a struct containing resolved names and raw metadata values
*/
MethodDefEntry DotNetLoader::parseMethodDefRow(const std::vector<char>& buffer, size_t& offset, const MetadataTableInfo& tablesInfo, const StringsStream& strings, const BlobStream& blob)
{
	MethodDefEntry entry{};
	// RVA: 4 bytes
	entry.rva = readIndex(buffer, offset, 4);
	// ImplFlags: 2 bytes
	entry.implFlags = readIndex(buffer, offset, 2);
	// ImplFlags: 2 bytes
	entry.flags = readIndex(buffer, offset, 2);
	// Name index (#Strings)
	int indexSize = getHeapIndexSize(tablesInfo.heapSizes, 's');
	entry.nameIndex = readIndex(buffer, offset, indexSize);
	entry.name = getStringAtOffset(strings, entry.nameIndex);
	// signature index (#Blob)
	indexSize = getHeapIndexSize(tablesInfo.heapSizes, 'b');
	entry.signatureIndex = readIndex(buffer, offset, indexSize);
	entry.signature = getBlobAtOffset(blob, entry.signatureIndex);
	// paramList (row index)
	indexSize = getTableIndexSize(tablesInfo.rowCounts[(int)MetadataTable::Param]);
	entry.paramList = readIndex(buffer, offset, indexSize);
	return entry;
}

/*
parses a single row from the MemberRef table
@param buffer - reference to a vector containing the binary data of the PE file.
@param offset - the offset of the file
@param tablesInfo - the information about the tables
@param strings - the strings found in the file
@param blob - the blob of the file
@return a struct containing resolved names and raw metadata values
*/
MemberRefEntry DotNetLoader::parseMemberRefRow(const std::vector<char>& buffer, size_t& offset, const MetadataTableInfo& tablesInfo, const StringsStream& strings, const BlobStream& blob)
{
	MemberRefEntry entry{};
	// class index (TypeDefOrRef coded index)
	int indexSize = getCodedIndexSize(tablesInfo.rowCounts, { (int)MetadataTable::TypeDef, (int)MetadataTable::TypeRef, (int)MetadataTable::ModuleRef, (int)MetadataTable::MethodDef, (int)MetadataTable::TypeSpec }, 3);
	entry.classIndex = readIndex(buffer, offset, indexSize);
	// name (#Strings)
	indexSize = getHeapIndexSize(tablesInfo.heapSizes, 's');
	entry.nameIndex = readIndex(buffer, offset, indexSize);
	entry.name = getStringAtOffset(strings, entry.nameIndex);
	// signature (#Blob)
	indexSize = getHeapIndexSize(tablesInfo.heapSizes, 'b');
	entry.signatureIndex = readIndex(buffer, offset, indexSize);
	entry.signature = getBlobAtOffset(blob, entry.signatureIndex);
	return entry;
}

/*
calculates the file offset for the start of a specific metadata table
@param table - the metadataTable enum to locate
@param tablesStream - the parsed #~ stream header containing row counts and heap flags
@return the file offset where the first row of the requested table is located
*/
size_t DotNetLoader::getTableStartOffset(MetadataTable table,const MetadataTableInfo& tablesStream)
{
	size_t offset = tablesStream.rowDataOffset;

	for (int t = 0; t < (int)table; t++)
	{
		if (tablesStream.rowCounts[t] == 0)
			continue; 

		offset += tablesStream.rowCounts[t] * getRowSize((MetadataTable)t, tablesStream);
	}

	return offset;
}

/*
calculates the physical width in bytes of a single row for a metadata table
@param table - the specific table to measure
@param tablesInfo - the metadata header containing heap flags and row counts for all tables
@return the number of bytes consumed by one row in the specified table
*/
size_t DotNetLoader::getRowSize(MetadataTable table, const MetadataTableInfo& tablesInfo)
{
	size_t size = 0;
	auto rowCounts = tablesInfo.rowCounts;
	uint8_t heapSizes = tablesInfo.heapSizes;

	switch (table)
	{
	case MetadataTable::Module:
		size += 2; // Generation
		size += (heapSizes & 0x1) ? 4 : 2; // Name (String)
		size += (heapSizes & 0x2) ? 4 : 2; // Mvid (GUID)
		size += (heapSizes & 0x2) ? 4 : 2; // EncId (GUID)
		size += (heapSizes & 0x2) ? 4 : 2; // EncBaseId (GUID)
		break;

	case MetadataTable::TypeRef:
		size += getCodedIndexSize(
			rowCounts,
			{ (int)MetadataTable::Module, (int)MetadataTable::ModuleRef, (int)MetadataTable::AssemblyRef, (int)MetadataTable::TypeRef },
			2
		); // ResolutionScope
		size += (heapSizes & 0x1) ? 4 : 2; // Name
		size += (heapSizes & 0x1) ? 4 : 2; // Namespace
		break;

	case MetadataTable::TypeDef:
		size += 4; // Flags
		size += (heapSizes & 0x1) ? 4 : 2; // TypeName
		size += (heapSizes & 0x1) ? 4 : 2; // TypeNamespace

		// --- TIKUN 1: Extends is dynamic, not hardcoded 4 ---
		size += getCodedIndexSize(
			rowCounts,
			{ (int)MetadataTable::TypeDef, (int)MetadataTable::TypeRef, (int)MetadataTable::TypeSpec },
			2
		); // Extends

		size += (rowCounts[(int)MetadataTable::Field] > 0xFFFF) ? 4 : 2; // FieldList
		size += (rowCounts[(int)MetadataTable::MethodDef] > 0xFFFF) ? 4 : 2; // MethodList
		break;

	case MetadataTable::MethodDef:
		size += 4; // RVA
		size += 2; // ImplFlags
		size += 2; // Flags
		size += (heapSizes & 0x1) ? 4 : 2; // Name

		// --- TIKUN 2: Signature resides in BLOB heap (0x04), not GUID (0x02) ---
		size += (heapSizes & 0x04) ? 4 : 2; // Signature

		// --- TIKUN 3: ParamList points to PARAM table, not Field table ---
		size += (rowCounts[(int)MetadataTable::Param] > 0xFFFF) ? 4 : 2; // ParamList
		break;

	case MetadataTable::MemberRef:
		size += getCodedIndexSize(
			rowCounts,
			{ (int)MetadataTable::TypeDef, (int)MetadataTable::TypeRef, (int)MetadataTable::ModuleRef, (int)MetadataTable::MethodDef, (int)MetadataTable::TypeSpec },
			3
		); // Class
		size += (heapSizes & 0x1) ? 4 : 2; // Name
		size += (heapSizes & 0x04) ? 4 : 2; // Signature (Blob check corrected here too just in case)
		break;
	case MetadataTable::Param:
		size += 2; // Flags
		size += 2; // Sequence
		size += (heapSizes & 0x1) ? 4 : 2; // Name
		break;

	case MetadataTable::StandAloneSig:
		size += (heapSizes & 0x04) ? 4 : 2; // Signature (index into #Blob heap)
		break;

	case MetadataTable::Assembly:
		size += 4; // HashAlgId
		size += 2; // MajorVersion
		size += 2; // MinorVersion
		size += 2; // BuildNumber
		size += 2; // RevisionNumber
		size += 4; // Flags
		size += (heapSizes & 0x04) ? 4 : 2; // PublicKey (Blob Index)
		size += (heapSizes & 0x1) ? 4 : 2;  // Name (String Index)
		size += (heapSizes & 0x1) ? 4 : 2;  // Culture (String Index)
		break;
	case MetadataTable::CustomAttribute:
		// 1. Parent (HasCustomAttribute Coded Index)
		// Targets: MethodDef, Field, TypeRef, TypeDef, Param, InterfaceImpl, MemberRef, Module, Permission, 
		// Property, Event, StandAloneSig, ModuleRef, TypeSpec, Assembly, AssemblyRef, File, ExportedType, 
		// ManifestResource, GenericParam, GenericParamConstraint, MethodSpec
		size += getCodedIndexSize(rowCounts,
			{
				(int)MetadataTable::MethodDef, (int)MetadataTable::Field, (int)MetadataTable::TypeRef, (int)MetadataTable::TypeDef,
				(int)MetadataTable::Param, (int)MetadataTable::InterfaceImpl, (int)MetadataTable::MemberRef, (int)MetadataTable::Module,
				(int)MetadataTable::Property, (int)MetadataTable::Event, (int)MetadataTable::StandAloneSig,
				(int)MetadataTable::ModuleRef, (int)MetadataTable::TypeSpec, (int)MetadataTable::Assembly, (int)MetadataTable::AssemblyRef,
				(int)MetadataTable::File, (int)MetadataTable::ExportedType, (int)MetadataTable::ManifestResource, (int)MetadataTable::GenericParam,
				(int)MetadataTable::GenericParamConstraint, (int)MetadataTable::MethodSpec
			},
			5 // HasCustomAttribute uses 5 bits for the tag
		);

		// 2. Type (CustomAttributeType Coded Index)
		// Targets: MethodDef, MemberRef (Constructors)
		size += getCodedIndexSize(rowCounts,
			{ (int)MetadataTable::MethodDef, (int)MetadataTable::MemberRef },
			3 // CustomAttributeType uses 3 bits for the tag
		);

		// 3. Value (#Blob Heap Index)
		size += (heapSizes & 0x04) ? 4 : 2;
		break;
	case MetadataTable::AssemblyRef:
		size += 2; // Major
		size += 2; // Minor
		size += 2; // Build
		size += 2; // Revision
		size += 4; // Flags
		size += (heapSizes & 0x04) ? 4 : 2; // PublicKeyOrToken (Blob)
		size += (heapSizes & 0x1) ? 4 : 2;  // Name (String)
		size += (heapSizes & 0x1) ? 4 : 2;  // Culture (String)
		size += (heapSizes & 0x04) ? 4 : 2; // HashValue (Blob)
		break;
	case MetadataTable::Field:
		size += 2; // Flags (uint16)
		size += (heapSizes & 0x01) ? 4 : 2; // Name (String Index)
		size += (heapSizes & 0x04) ? 4 : 2; // Signature (Blob Index)
		break;

	case MetadataTable::InterfaceImpl:
		size += (rowCounts[(int)MetadataTable::TypeDef] > 0xFFFF) ? 4 : 2;
		size += getCodedIndexSize(rowCounts, { (int)MetadataTable::TypeDef, (int)MetadataTable::TypeRef, (int)MetadataTable::TypeSpec }, 2); // Interface
		
		break;
	case MetadataTable::Constant: // constants of the program
		size += 2; // Type
		size += getCodedIndexSize(rowCounts, { (int)MetadataTable::Field, (int)MetadataTable::Param, (int)MetadataTable::Property }, 2); // Parent
		size += (heapSizes & 0x04) ? 4 : 2; // Value (Blob)
		break;

	case MetadataTable::Property: // definition of class properties
		size += 2; // Flags
		size += (heapSizes & 0x01) ? 4 : 2; // Name
		size += (heapSizes & 0x04) ? 4 : 2; // Type (Blob)
		break;
	default:
		std::cerr << "Warning: getRowSize not implemented for table " << (int)table << "\n";
		size = 0;
		break;
	}
	return size;
}

BlobEntry& DotNetLoader::GetFieldSignature(FieldEntry& field) 
{
	return field.signature;
}

/*
* this func parses a Module row from the metadata table
* @param buffer - reference to a vector containing the binary data.
* @param offset - the offset in the buffer where the Module row starts
* @param tablesStream - reference to MetadataTableInfo struct containing info about the tables stream.
* @param stringsStream - reference to StringsStream struct containing info about the #Strings stream.
* @param guidStream - reference to GuidStream struct containing info about the #GUID stream.
* @return the parsed ModuleEntry struct
*/
ModuleEntry DotNetLoader::parseModuleRow(const std::vector<char>& buffer, size_t offset, const MetadataTableInfo& tablesStream, const StringsStream& stringsStream, const GuidStream& guidStream)
{
	ModuleEntry entry{};
	size_t pos = offset;  // CUURENT OFFSET

	// 1. Generation (uint16)
	entry.generation = *reinterpret_cast<const uint16_t*>(&buffer[pos]);
	pos += sizeof(uint16_t); 
	std::cout << "Module Generation: " << entry.generation << "\n";

	// 2. Name (String index)
	int indexSize = getHeapIndexSize(tablesStream.heapSizes, 's'); // 'String' heap flag
	if (indexSize == 2) {
		entry.name = *reinterpret_cast<const uint16_t*>(&buffer[pos]);
		pos += 2;
	}
	else {
		entry.name = *reinterpret_cast<const uint32_t*>(&buffer[pos]);
		pos += 4;
	}
	std::cout << "Module Name Index: " << entry.name << "\n";

	// take value of the name
	entry.moduleName = getStringAtOffset(stringsStream, entry.name);
	std::cout << "Module Name: " << entry.moduleName << std::endl;

	// 3. Mvid (GUID index)
	indexSize = getHeapIndexSize(tablesStream.heapSizes, 'g'); // 'GUID' heap flag
	if (indexSize == 2) {
		entry.mvid = *reinterpret_cast<const uint16_t*>(&buffer[pos]);
		pos += 2;
	}
	else {
		entry.mvid = *reinterpret_cast<const uint32_t*>(&buffer[pos]);
		pos += 4;
	}
	std::cout << "Module Mvid Index: " << entry.mvid << "\n";
	
	// take value of the guid
	entry.mvidString = guidStream.guids[entry.mvid - 1].formatted;
	std::cout << "Formatted Mvid: " << entry.mvidString << std::endl;

	return entry;
}

/*
parses a single row from the TypeRef table
@param buffer - reference to a vector containing the binary data of the PE file.
@param offset - the offset of the file
@param tablesStream - the information about the tables
@param strings - the strings found in the file
@return a struct containing resolved names and raw metadata values
*/
TypeRefEntry DotNetLoader::parseTypeRefRow(const std::vector<char>& buffer, size_t& offset, const MetadataTableInfo& tablesStream, const StringsStream& stringsStream)
{
	TypeRefEntry entry{};
	size_t pos = offset;
	// resolutionScope (coded index)
	int resolutionScopeSize = getCodedIndexSize(
		tablesStream.rowCounts,
		{
			(int)MetadataTable::Module,
			(int)MetadataTable::ModuleRef,
			(int)MetadataTable::AssemblyRef,
			(int)MetadataTable::TypeRef
		},
		2 // tag bits
	);
	if (resolutionScopeSize == 2)
	{
		entry.resolutionScope = *reinterpret_cast<const uint16_t*>(&buffer[pos]);
		pos += 2;
	}
	else
	{
		entry.resolutionScope = *reinterpret_cast<const uint32_t*>(&buffer[pos]);
		pos += 4;
	}
	// name (string index)
	int stringIndexSize = getHeapIndexSize(tablesStream.heapSizes, 's');
	if (stringIndexSize == 2)
	{
		entry.name = *reinterpret_cast<const uint16_t*>(&buffer[pos]);
		pos += 2;
	}
	else
	{
		entry.name = *reinterpret_cast<const uint32_t*>(&buffer[pos]);
		pos += 4;
	}
	// namespace (string index)
	if (stringIndexSize == 2)
	{
		entry.nameSpace = *reinterpret_cast<const uint16_t*>(&buffer[pos]);
		pos += 2;
	}
	else
	{
		entry.nameSpace = *reinterpret_cast<const uint32_t*>(&buffer[pos]);
		pos += 4;
	}
	// advance offset for next row
	offset = pos;

	return entry;
}

/*
parses a single row from the Param table
@param buffer - reference to a vector containing the binary data of the PE file.
@param offset - the offset of the file
@param tablesInfo - the information about the tables
@param strings - the strings found in the file
@return a struct containing resolved names and raw metadata values
*/
ParamEntry DotNetLoader::parseParamRow(const std::vector<char>& buffer, size_t& offset, const MetadataTableInfo& tablesInfo, const StringsStream& strings)
{
	ParamEntry entry{};

	// Flags: 2 bytes
	entry.flags = readIndex(buffer, offset, 2);
	// Sequence: 2 bytes
	entry.sequence = readIndex(buffer, offset, 2);
	// Name index (#Strings)
	int indexSize = getHeapIndexSize(tablesInfo.heapSizes, 's');
	entry.nameIndex = readIndex(buffer, offset, indexSize);
	entry.name = getStringAtOffset(strings, entry.nameIndex);


	return entry;
}

/*
parses a single row from the CustomAttribute table
@param buffer - reference to a vector containing the binary data of the PE file.
@param offset - the offset of the file
@param tablesInfo - the information about the tables
@param blob - the blob of the file
@return a struct containing resolved names and raw metadata values
*/
CustomAttributeEntry DotNetLoader::parseCustomAttributeRow(const std::vector<char>& buffer, size_t& offset, const MetadataTableInfo& tablesInfo, const BlobStream& blobStream)
{
	CustomAttributeEntry entry{};

	// Parent (HasCustomAttribute)
	// We need the size for 5 tag bits
	int indexSize = getCodedIndexSize(tablesInfo.rowCounts,
		{
			(int)MetadataTable::MethodDef, (int)MetadataTable::Field, (int)MetadataTable::TypeRef, (int)MetadataTable::TypeDef,
			(int)MetadataTable::Param, (int)MetadataTable::InterfaceImpl, (int)MetadataTable::MemberRef, (int)MetadataTable::Module,
			(int)MetadataTable::Property, (int)MetadataTable::Event, (int)MetadataTable::StandAloneSig,
			(int)MetadataTable::ModuleRef, (int)MetadataTable::TypeSpec, (int)MetadataTable::Assembly, (int)MetadataTable::AssemblyRef,
			(int)MetadataTable::File, (int)MetadataTable::ExportedType, (int)MetadataTable::ManifestResource, (int)MetadataTable::GenericParam,
			(int)MetadataTable::GenericParamConstraint, (int)MetadataTable::MethodSpec
		},
		5
	);
	entry.parent = readIndex(buffer, offset, indexSize);

	// Type (CustomAttributeType)
	// We need the size for 3 tag bits
	indexSize = getCodedIndexSize(tablesInfo.rowCounts, { (int)MetadataTable::MethodDef, (int)MetadataTable::MemberRef }, 3);
	entry.type = readIndex(buffer, offset, indexSize);

	// Value (#Blob)
	indexSize = getHeapIndexSize(tablesInfo.heapSizes, 'b');
	entry.valueIndex = readIndex(buffer, offset, indexSize);

	// Fetch Blob Data immediately
	BlobEntry b = getBlobAtOffset(blobStream, entry.valueIndex);
	entry.value = b.value;

	return entry;
}

/*
parses a single row from the Assembly table
@param buffer - reference to a vector containing the binary data of the PE file.
@param offset - the offset of the file
@param tablesInfo - the information about the tables
@param strings - the strings found in the file
@param blob - the blob of the file
@return a struct containing resolved names and raw metadata values
*/
AssemblyEntry DotNetLoader::parseAssemblyRow(const std::vector<char>& buffer, size_t& offset, const MetadataTableInfo& tablesInfo, const StringsStream& strings, const BlobStream& blob)
{
	AssemblyEntry entry{};

	// HashAlgId (4 bytes)
	entry.hashAlgId = readIndex(buffer, offset, 4);

	// Version (4 parts, 2 bytes each)
	entry.majorVersion = readIndex(buffer, offset, 2);
	entry.minorVersion = readIndex(buffer, offset, 2);
	entry.buildNumber = readIndex(buffer, offset, 2);
	entry.revisionNumber = readIndex(buffer, offset, 2);

	// Flags (4 bytes)
	entry.flags = readIndex(buffer, offset, 4);

	// PublicKey (#Blob)
	int indexSize = getHeapIndexSize(tablesInfo.heapSizes, 'b');
	entry.publicKeyIndex = readIndex(buffer, offset, indexSize);

	BlobEntry b = getBlobAtOffset(blob, entry.publicKeyIndex);
	entry.publicKey = b.value;

	// Name (#Strings)
	indexSize = getHeapIndexSize(tablesInfo.heapSizes, 's');
	entry.nameIndex = readIndex(buffer, offset, indexSize);
	entry.name = getStringAtOffset(strings, entry.nameIndex);

	// Culture (#Strings)
	entry.cultureIndex = readIndex(buffer, offset, indexSize);
	entry.culture = getStringAtOffset(strings, entry.cultureIndex);

	return entry;
}

/*
parses a single row from the AssemblyRef table
@param buffer - reference to a vector containing the binary data of the PE file.
@param offset - the offset of the file
@param tablesInfo - the information about the tables
@param strings - the strings found in the file
@param blob - the blob of the file
@return a struct containing resolved names and raw metadata values
*/
AssemblyRefEntry DotNetLoader::parseAssemblyRefRow(const std::vector<char>& buffer, size_t& offset, const MetadataTableInfo& tablesInfo, const StringsStream& strings, const BlobStream& blobStream)
{
	AssemblyRefEntry entry{};

	// Version
	entry.majorVersion = readIndex(buffer, offset, 2);
	entry.minorVersion = readIndex(buffer, offset, 2);
	entry.buildNumber = readIndex(buffer, offset, 2);
	entry.revisionNumber = readIndex(buffer, offset, 2);

	// Flags
	entry.flags = readIndex(buffer, offset, 4);

	// Public Key or Token (#Blob)
	int blobIndexSize = getHeapIndexSize(tablesInfo.heapSizes, 'b');
	entry.publicKeyOrTokenIndex = readIndex(buffer, offset, blobIndexSize);

	BlobEntry b = getBlobAtOffset(blobStream, entry.publicKeyOrTokenIndex);
	entry.publicKeyOrToken = b.value;

	// Name (#Strings)
	int stringIndexSize = getHeapIndexSize(tablesInfo.heapSizes, 's');
	entry.nameIndex = readIndex(buffer, offset, stringIndexSize);
	entry.name = getStringAtOffset(strings, entry.nameIndex);

	// Culture (#Strings)
	entry.cultureIndex = readIndex(buffer, offset, stringIndexSize);
	entry.culture = getStringAtOffset(strings, entry.cultureIndex);

	// Hash Value (#Blob)
	entry.hashValueIndex = readIndex(buffer, offset, blobIndexSize);
	// We usually ignore the hash value for simple decompilation, but we must read the index to advance offset

	return entry;
}

/*
parses a single row from the Field table
@param buffer - reference to a vector containing the binary data of the PE file.
@param offset - the offset of the file
@param tablesInfo - the information about the tables
@param strings - the strings found in the file
@param blob - the blob of the file
@return a struct containing resolved names and raw metadata values
*/
FieldEntry DotNetLoader::parseFieldRow(const std::vector<char>& buffer, size_t& offset, const MetadataTableInfo& tablesInfo, const StringsStream& strings, const BlobStream& blob)
{
	FieldEntry entry{};
	// read flags - 2 bytes
	entry.flags = *reinterpret_cast<const uint16_t*>(&buffer[offset]);
	offset += 2;
	// read name - strings index
	int stringsIndexSize = getHeapIndexSize(tablesInfo.heapSizes, 's');
	uint32_t nameIndex = readIndex(buffer, offset, stringsIndexSize);
	entry.name = getStringAtOffset(strings, nameIndex);
	// read signature - blob index
	int blobIndexSize = getHeapIndexSize(tablesInfo.heapSizes, 'b');
	uint32_t signatureIndex = readIndex(buffer, offset, blobIndexSize);
	entry.signatureIndex = signatureIndex;
	
	// Actually parse and store the signature from blob
	if (signatureIndex != 0) {
		entry.signature = getBlobAtOffset(blob, signatureIndex);
	}
	
	return entry;
}

/*
keeping all tables values in a designated vector
@param buffer - reference to a vector containing the binary data of the PE file.
@param tablesInfo - the information about the tables
@param strings - the strings found in the file
@param blob - the blob of the file
@param guid - the globally unique identifier table
@return a struct containing resolved names and raw metadata values
*/
void DotNetLoader::parseAllMetadataTables(const std::vector<char>& buffer, const MetadataTableInfo& tablesInfo, const StringsStream& strings, const BlobStream& blob, const GuidStream& guid)
{
	// clear all vectors to prevent duplicate data if called twice
	_typeDefs.clear();
	_methodDefs.clear();
	_memberRefs.clear();
	_typeRefs.clear();
	_fieldDefs.clear();
	_module.clear();
	_param.clear();
	_customAttribute.clear();
	_assembly.clear();
	_assemblyRef.clear();
	_standAloneSigBlobIndices.clear();

	// table 0x00: Module
	if (tablesInfo.rowCounts[0x00] > 0)
	{
		size_t offset = getTableStartOffset(MetadataTable::Module, tablesInfo);
		for (uint32_t i = 0; i < tablesInfo.rowCounts[0x00]; i++) 
		{
			_module.push_back(parseModuleRow(buffer, offset, tablesInfo, strings, guid));
		}
	}

	// table 0x01: TypeRef
	if (tablesInfo.rowCounts[0x01] > 0)
	{
		size_t offset = getTableStartOffset(MetadataTable::TypeRef, tablesInfo);
		for (uint32_t i = 0; i < tablesInfo.rowCounts[0x01]; i++)
		{
			_typeRefs.push_back(parseTypeRefRow(buffer, offset, tablesInfo, strings));
		}
	}

	// table 0x02: TypeDef
	if (tablesInfo.rowCounts[0x02] > 0)
	{
		size_t offset = getTableStartOffset(MetadataTable::TypeDef, tablesInfo);
		for (uint32_t i = 0; i < tablesInfo.rowCounts[0x02]; i++)
		{
			_typeDefs.push_back(parseTypeDefRow(buffer, offset, tablesInfo, strings));
		}
	}

	// table 0x04: Field
	if (tablesInfo.rowCounts[0x04] > 0)
	{
		size_t offset = getTableStartOffset(MetadataTable::Field, tablesInfo);
		for (uint32_t i = 0; i < tablesInfo.rowCounts[0x04]; i++)
		{
			_fieldDefs.push_back(parseFieldRow(buffer, offset, tablesInfo, strings, blob));
		}
	}

	// table 0x06: MethodDef
	if (tablesInfo.rowCounts[0x06] > 0)
	{
		size_t offset = getTableStartOffset(MetadataTable::MethodDef, tablesInfo);
		for (uint32_t i = 0; i < tablesInfo.rowCounts[0x06]; i++)
		{
			_methodDefs.push_back(parseMethodDefRow(buffer, offset, tablesInfo, strings, blob));
		}
	}

	// table 0x08: Param
	if (tablesInfo.rowCounts[0x08] > 0)
	{
		size_t offset = getTableStartOffset(MetadataTable::Param, tablesInfo);
		for (uint32_t i = 0; i < tablesInfo.rowCounts[0x08]; i++)
		{
			_param.push_back(parseParamRow(buffer, offset, tablesInfo, strings));
		}
	}

	// table 0x0A: MemberRef
	if (tablesInfo.rowCounts[0x0A] > 0)
	{
		size_t offset = getTableStartOffset(MetadataTable::MemberRef, tablesInfo);
		for (uint32_t i = 0; i < tablesInfo.rowCounts[0x0A]; i++)
		{
			_memberRefs.push_back(parseMemberRefRow(buffer, offset, tablesInfo, strings, blob));
		}
	}

	// table 0x11: StandAloneSig (for local variable signatures)
	if ((int)MetadataTable::StandAloneSig < (int)tablesInfo.rowCounts.size() && tablesInfo.rowCounts[(int)MetadataTable::StandAloneSig] > 0)
	{
		size_t offset = getTableStartOffset(MetadataTable::StandAloneSig, tablesInfo);
		for (uint32_t i = 0; i < tablesInfo.rowCounts[(int)MetadataTable::StandAloneSig]; i++)
		{
			int indexSize = getHeapIndexSize(tablesInfo.heapSizes, 'b');
			uint32_t blobIndex = readIndex(buffer, offset, indexSize);
			_standAloneSigBlobIndices.push_back(blobIndex);
		}
	}

	// table 0x0C: CustomAttribute
	if (tablesInfo.rowCounts[0x0C] > 0)
	{
		size_t offset = getTableStartOffset(MetadataTable::CustomAttribute, tablesInfo);
		for (uint32_t i = 0; i < tablesInfo.rowCounts[0x0C]; i++)
		{
			_customAttribute.push_back(parseCustomAttributeRow(buffer, offset, tablesInfo, blob));
		}
	}

	// table 0x20: Assembly
	if (tablesInfo.rowCounts[0x20] > 0)
	{
		size_t offset = getTableStartOffset(MetadataTable::Assembly, tablesInfo);
		for (uint32_t i = 0; i < tablesInfo.rowCounts[0x20]; i++)
		{
			_assembly.push_back(parseAssemblyRow(buffer, offset, tablesInfo, strings, blob));
		}
	}

	// table 0x23: AssemblyRef
	if (tablesInfo.rowCounts[0x23] > 0)
	{
		size_t offset = getTableStartOffset(MetadataTable::AssemblyRef, tablesInfo);
		for (uint32_t i = 0; i < tablesInfo.rowCounts[0x23]; i++)
		{
			_assemblyRef.push_back(parseAssemblyRefRow(buffer, offset, tablesInfo, strings, blob));
		}
	}
}


ResolvedToken DotNetLoader::ResolveToken(uint32_t token)
{
	ResolvedToken result;

	// Safety check: ensure heaps are linked before attempting resolution
	if (_stringsHeap == nullptr || _blobHeap == nullptr)
	{
		std::cerr << "[!] ResolveToken called before heaps were set!" << std::endl;
		return result;
	}

	// extract table ID (top 8 bits) and row index (bottom 24 bits)
	uint8_t tableIndex = token >> 24;
	uint32_t rowIndex = (token & 0x00FFFFFF);

	// metadata rows are 1-indexed: row 0 is null/invalid
	if (rowIndex == 0)
	{
		return result;
	}

	switch (tableIndex)
	{
	case 0x01: // TypeRef (External Class)
		if (rowIndex <= _typeRefs.size())
		{
			const auto& tr = _typeRefs[rowIndex - 1];
			result.name = getStringAtOffset(*_stringsHeap, tr.name);
			result.fullParentName = getStringAtOffset(*_stringsHeap, tr.nameSpace);
			result.isValid = true;
		}
		break;
	case 0x02: // TypeDef (Internal Classes)
		if (rowIndex <= _typeDefs.size())
		{
			const auto& td = _typeDefs[rowIndex - 1];
			result.name = td.name; 
			result.fullParentName = td.nameSpace;
			result.isValid = true;
		}
		break;
	case 0x04: // Field (internal fields)
		if (rowIndex <= _fieldDefs.size())
		{
			const auto& fd = _fieldDefs[rowIndex - 1];
			result.name = fd.name;
			result.isField = true;
			// field attributes: static is bit 0x0010
			result.isStatic = (fd.flags & 0x0010) != 0;
			result.isValid = true;
		}
		break;
	case 0x06:
		if (rowIndex <= _methodDefs.size())
		{
			const auto& md = _methodDefs[rowIndex - 1];
			result.name = md.name;
			result.isMethod = true;
			result.isStatic = (md.flags & 0x0010) != 0;
			result.fullParentName = FindParentTypeNameForMethod(rowIndex);

			BlobEntry entry = getBlobAtOffset(*_blobHeap, md.signatureIndex);
			detectBlobKind(entry);
			result.paramCount = entry.methodSigInfo.paramCount;
			result.returnType = TypeSignatureToString(entry.methodSigInfo.returnType);
			result.isValid = true;
		}
		break;
	case 0x0A: // MemberRef (External Methods or Fields)
		if (rowIndex <= _memberRefs.size())
		{
			const auto& mr = _memberRefs[rowIndex - 1];
			result.name = getStringAtOffset(*_stringsHeap, mr.nameIndex); // Ensure we resolve offset to string

			uint32_t codedIndex = mr.classIndex;
			uint32_t tag = codedIndex & 0x07; // 3-bit tag for MemberRefParent
			uint32_t parentRow = codedIndex >> 3; // Row index in the target table

			// Resolve parent class name based on the tag
			if (tag == 1 && parentRow > 0 && parentRow <= _typeRefs.size()) // TypeRef
			{
				const auto& parentType = _typeRefs[parentRow - 1];
				std::string pNamespace = getStringAtOffset(*_stringsHeap, parentType.nameSpace);
				std::string pName = getStringAtOffset(*_stringsHeap, parentType.name);
				result.fullParentName = pNamespace.empty() ? pName : pNamespace + "." + pName;
			}
			else if (tag == 0 && parentRow > 0 && parentRow <= _typeDefs.size()) // TypeDef
			{
				const auto& parentType = _typeDefs[parentRow - 1];
				// Assuming TypeDef table already contains resolved strings, if not, use getStringAtOffset
				std::string pNamespace = parentType.nameSpace;
				std::string pName = parentType.name;
				result.fullParentName = pNamespace.empty() ? pName : pNamespace + "." + pName;
			}

			// Decode the signature to distinguish between Field and Method
			BlobEntry entry = getBlobAtOffset(*_blobHeap, mr.signatureIndex);

			// Check first byte of signature (CallingConvention)
			if (!entry.value.empty() && entry.value[0] == 0x06) // FIELD signature
			{
				result.isField = true;
				result.isStatic = true;
			}
			else // METHOD signature
			{
				result.isMethod = true;
				detectBlobKind(entry); // Parse method parameters from blob
				result.paramCount = entry.methodSigInfo.paramCount;
				result.returnType = TypeSignatureToString(entry.methodSigInfo.returnType);

				// Check HASTHIS flag (0x20) in calling convention byte
				if (!entry.value.empty())
				{
					// If HASTHIS is set, it's an instance method, so isStatic = false
					result.isStatic = (entry.value[0] & 0x20) == 0;
				}
			}
			result.isValid = true;
		}
		break;
	}
	return result;
}

/**
 * Searches the TypeDef table to find which class owns the given method.
 * In .NET metadata, TypeDefs own a range of methods defined in the MethodList column.
 */
std::string DotNetLoader::FindParentTypeNameForMethod(uint32_t methodRowId)
{
	// Iterate through all types defined in the metadata
	for (size_t i = 0; i < _typeDefs.size(); ++i)
	{
		uint32_t startMethod = _typeDefs[i].methodList;
		uint32_t endMethod;

		// If this is the last type, its range goes until the end of the MethodDef table
		if (i + 1 < _typeDefs.size()) {
			endMethod = _typeDefs[i + 1].methodList;
		}
		else {
			endMethod = (uint32_t)_methodDefs.size() + 1;
		}

		// Check if the requested methodRowId falls within this type's method range
		if (methodRowId >= startMethod && methodRowId < endMethod)
		{
			// Return the resolved name of the class (e.g., "Point")
			// Use getStringAtOffset if name is still an offset
			return _typeDefs[i].name;
		}
	}
	return "";
}

std::string DotNetLoader::TypeSignatureToString(const TypeSignature& ts)
{
	switch (ts.type)
	{
	case ElementType::VOID:    return "void";
	case ElementType::BOOLEAN: return "bool";
	case ElementType::CHAR:    return "char";
	case ElementType::I1:      return "sbyte";
	case ElementType::U1:      return "byte";
	case ElementType::I2:      return "short";
	case ElementType::U2:      return "ushort";
	case ElementType::I4:      return "int";
	case ElementType::U4:      return "uint";
	case ElementType::I8:      return "long";
	case ElementType::U8:      return "ulong";
	case ElementType::R4:      return "float";
	case ElementType::R8:      return "double";
	case ElementType::STRING:  return "string";
	case ElementType::OBJECT:  return "object";
	case ElementType::SZARRAY:
		if (ts.innerType)
			return TypeSignatureToString(*ts.innerType) + "[]";
		return "object[]";
	case ElementType::CLASS:
	case ElementType::VALUETYPE:
	{
		uint32_t token = 0;
		uint32_t tag = ts.typeDefOrRef & 3;
		uint32_t row = ts.typeDefOrRef >> 2;
		if (tag == 0) token = 0x02000000 | row;
		else if (tag == 1) token = 0x01000000 | row;
		else if (tag == 2) token = 0x1B000000 | row;
		if (token != 0) {
			ResolvedToken rt = ResolveToken(token);
			std::string ns = rt.fullParentName;
			std::string nm = rt.name;
			if (!ns.empty() && !nm.empty()) return ns + "." + nm;
			return nm.empty() ? ns : nm;
		}
		return "";
	}
	default:
		return "";
	}
}

std::vector<std::string> DotNetLoader::GetLocalVarTypes(uint32_t localVarSigToken)
{
	std::vector<std::string> result;
	if (localVarSigToken == 0 || _blobHeap == nullptr) return result;

	uint8_t tableIndex = static_cast<uint8_t>(localVarSigToken >> 24);
	uint32_t rowIndex = (localVarSigToken & 0x00FFFFFF);
	if (tableIndex != 0x11 || rowIndex == 0) return result;
	if (rowIndex > _standAloneSigBlobIndices.size()) return result;

	uint32_t blobIndex = _standAloneSigBlobIndices[rowIndex - 1];
	BlobEntry entry = getBlobAtOffset(*_blobHeap, blobIndex);
	if (entry.value.empty() || entry.value[0] != 0x07) return result;

	size_t pos = 1;
	uint32_t count = readCompressedUInt(entry.value, pos);
	if (count > 1000) return result;

	for (uint32_t i = 0; i < count && pos < entry.value.size(); i++)
	{
		TypeSignature ts = parseType(entry.value, pos);
		std::string name = TypeSignatureToString(ts);
		result.push_back(name.empty() ? "var" : name);
	}
	return result;
}


std::set<std::string> DotNetLoader::getAllRequiredNamespaces() const {
	std::set<std::string> namespaces;

	for (const auto& ref : _typeRefs) {
		if (!ref.nameNamespace.empty() && ref.nameNamespace != "<Module>") {
			namespaces.insert(ref.nameNamespace);
		}
	}

	for (const auto& def : _typeDefs) {
		if (!def.nameSpace.empty() && def.nameSpace != "<Module>") {
			namespaces.insert(def.nameSpace);
		}
	}

	return namespaces;
}

