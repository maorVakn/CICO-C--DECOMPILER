#include "FileUtils.h"

/*
* FileUtils.cpp
 * This file contains the implementation of the FileUtils class, which provides utility functions for file operations.
 * Currently, it includes a function to read binary files into a buffer.
 */

/*
 * Function: readBinFile
 * Reads a binary file into a buffer.
 * Parameters:
 * - filePath: The path to the binary file to be read.
 * - buffer: A vector that will hold the contents of the file.
 */ 
void FileUtils::readBinFile(const std::string& filePath, std::vector<char>& buffer)
{
	std::ifstream file(filePath, std::ios::binary | std::ios::ate); // puts the get pointer in the end of the file

	if (!file.is_open())
	{
		std::cerr << "Error opening file: " << filePath << std::endl;
		return;
	}

	//reading the size of the file
	std::streamsize size = file.tellg();
	file.seekg(0);

	//allocating the buffer string
	buffer.resize(size);

	//reading the file into the buffer
	if (!file.read(buffer.data(), size))
	{
		std::cerr << "Error reading file: " << filePath << std::endl;
		return;
	}
	file.close();

	//just for checking
	std::cout << "Successfully read " << size << " bytes from " << filePath << "\n";
	//reading 64 bytes from the buffer in hex
	std::cout << "First 64 bytes (hex):\n";
	for (int i = 0; i < 64 && i < size; i++)
	{
		printf("%02X ", static_cast<unsigned char>(buffer[i]));
		if ((i + 1) % 16 == 0) std::cout << "\n";
	}
	std::cout << "\n";
}
