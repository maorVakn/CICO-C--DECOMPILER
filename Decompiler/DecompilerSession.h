#pragma once
#include "DotNetLoader.h"
#include "Disassembler.h"
#include "Idioms.h"
#include "ControlFlowGraph.h"
#include "DataFlowAnalysis.h"
#include "TypeAnalysis.h"
#include "ControlFlowAnalyzer.h"
#include <sstream>
#include <map>
#include <vector>


struct DecompilerResult
{
	int status_code = 200;
	std::string code;
	std::string cfg;
};


// this class will take the raw bytes and return a structure containing everything the client needs
class DecompilerSession
{
public:
	DecompilerResult process(const std::vector<char>& buffer);
};