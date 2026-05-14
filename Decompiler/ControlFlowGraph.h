#pragma once
#include <vector>
#include "Structs.h"
#include  <map>
#include <sstream>
#include <iomanip>


class ControlFlowGraph
{
private: 
	std::vector<BasicBlock> _blocks;
	std::vector<DecodedInstruction> _instructions;
	// Key: Instruction Offset (RVA), Value: Block Index
	std::map<int, int> _offsetToBlockIndex;
	std::vector<int> findLeaders();
	void createBlocks(const std::vector<int>& leaders);
	void connectEdges();

	bool IsUnconditionalBranch(const std::string& op);
	bool IsConditionalBranch(const std::string& op);
	bool IsTerminator(const std::string& op);
	int ParseTargetOffset(const std::string& operand);

	std::vector<int> ParseSwitchTargets(const std::string& operand);

public:
	std::vector<BasicBlock> getBasicBlocks() const { return _blocks; }
	ControlFlowGraph(const std::vector<DecodedInstruction>& instructions);
	const std::vector<BasicBlock>& getBlocks() const { return _blocks; }
	void Build();
	void printForDebug();
	std::string ExportToDot();
};

