#pragma once
#include <cstdint>


class CliHeaderInfo
{
private:
	uint32_t rva;
	uint32_t size;

public: 
	CliHeaderInfo(uint32_t rva = 0, uint32_t size = 0) : rva(rva), size(size) {}

	bool isDotNet() const { return rva != 0 && size != 0; }
	uint32_t getRVA() const { return rva; }
	uint32_t getSize() const { return size; }
	void setRVA(uint32_t rva) { this->rva = rva; }
	void setSize(uint32_t size) { this->size = size; }
};

