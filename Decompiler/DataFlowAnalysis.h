#pragma once
#include <string>
#include <vector>
#include "ControlFlowGraph.h"


class DataFlowAnalysis
{
private:
	const ControlFlowGraph& _cfg;
	std::map<std::string, Variable> _variables;
	bool IsDef(const std::string& opcode);

	bool IsUse(const std::string& opcode);

	std::string ExtractVariableName(const DecodedInstruction& inst);

public:
	DataFlowAnalysis(const ControlFlowGraph& cfg);
	void Analyze();
	void PrintResults() const;

};

