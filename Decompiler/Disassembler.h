#pragma once

#include "DotNetLoader.h"
#include "OpCodeData.h"
#include <sstream> 
#include <iomanip>

class Disassembler
{
public:
	MethodBody readMethodBody(DotNetLoader& loader, const std::vector<char>& buffer, uint32_t methodRVA); // Extracts raw IL bytes and header info
	std::string resolveMetadataToken(uint32_t token, DotNetLoader& loader);
	std::vector<DecodedInstruction> disassemble(MethodBody& body, DotNetLoader& loader, UsStream& us);
	size_t getOperandSize(const OperandType& type) const;


private:
	std::string getStringByToken(uint32_t token, const UsStream& us);
};