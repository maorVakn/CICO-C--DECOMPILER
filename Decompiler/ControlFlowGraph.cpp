#include "ControlFlowGraph.h"
#include <set>
#include <sstream>

/*
* Constructor that initializes the Control Flow Graph with a list of decoded instructions.
*/
ControlFlowGraph::ControlFlowGraph(const std::vector<DecodedInstruction>& instructions)
{
	_instructions = instructions;
	Build(); // the cfg
	printForDebug(); 
	std::cout << ExportToDot() << std::endl;
}

/*
* Builds the Control Flow Graph by identifying basic blocks and connecting them.
*/
void ControlFlowGraph::Build()
{
	// 1. Identify leaders
	std::vector<int> leaders = findLeaders();

	// 2. Create basic blocks
	createBlocks(leaders);

	// 3. Connect edges between blocks
	connectEdges();
}

/*
* Prints the Control Flow Graph data for debugging purposes.
*/
void ControlFlowGraph::printForDebug() {
	std::cout << "=== Control Flow Graph ===" << std::endl;
	for (const auto& block : _blocks) {
		std::cout << "BLOCK " << block.id
			<< " [Offset: IL_" << std::hex << std::uppercase << block.startOffset
			<< " - IL_" << block.endOffset << std::dec << "]" << std::endl;

		// Print Instructions (Simplified)
		for (const auto& inst : block.instructions) {
			std::cout << "    " << inst.opCodeName << " " << inst.operandText << std::endl;
		}

		// Print Edges
		if (block.outgoingEdges.empty()) {
			std::cout << "    -> END (Return/Exit)" << std::endl;
		}
		else {
			for (const auto& edge : block.outgoingEdges) 
			{
				std::string typeStr;
				switch (edge.type) 
				{
				case EdgeType::Normal:
					typeStr = "Normal"; 
					break;
				case EdgeType::TrueBranch: 
					typeStr = "True (Jump)"; 
					break;
				case EdgeType::FalseBranch: 
					typeStr = "False (Fallthrough)"; 
					break;
				case EdgeType::LoopBack: 
					typeStr = "LoopBack"; 
					break;
				case EdgeType::Exception: 
					typeStr = "Exception"; 
					break;
				}
				std::cout << "    -> GO TO Block " << edge.targetBlockId << " [" << typeStr << "]" << std::endl;
			}
		}
		std::cout << "--------------------------------" << std::endl;
	}
}

std::string ControlFlowGraph::ExportToDot()
{
	std::stringstream ss;

	ss << "digraph CFG {\n";
	ss << "    graph [fontname=\"Consolas\", rankdir=\"TB\"];\n";
	ss << "    node [shape=record, fontname=\"Consolas\", style=filled, fillcolor=\"#F8F9FA\"];\n";
	ss << "    edge [fontname=\"Consolas\"];\n";

	for (const auto& block : _blocks)
	{

		ss << "    Block" << block.id << " [label=\"{";

		ss << "BLOCK " << block.id << " (Offsets: "
			<< std::hex << std::uppercase << block.startOffset << "-" << block.endOffset << ")";
		ss << "|"; 

		for (const auto& inst : block.instructions)
		{
			std::string operand = inst.operandText;
			for (char& c : operand) {
				if (c == '"') c = '\'';
				if (c == '{' || c == '}' || c == '<' || c == '>') c = ' '; 
			}

			ss << inst.opCodeName << " " << operand << "\\l";
		}

		ss << "}\"];\n";

		for (const auto& edge : block.outgoingEdges)
		{
			std::string color = "black";
			std::string label = "";
			std::string style = "solid";

			switch (edge.type)
			{
			case EdgeType::TrueBranch:
				color = "#28a745";
				label = "True";
				break;
			case EdgeType::FalseBranch:
				color = "#dc3545";
				label = "False";
				break;
			case EdgeType::LoopBack:
				color = "#007bff";
				label = "Loop";
				style = "dashed"; 
				break;
			case EdgeType::Exception:
				color = "orange";
				label = "Exception";
				break;
			case EdgeType::Normal:
			default:
				color = "black";
				break;
			}

			ss << "    Block" << block.id << " -> Block" << edge.targetBlockId
				<< " [color=\"" << color << "\", label=\"" << label << "\", style=\"" << style << "\"];\n";
		}
	}

	ss << "}\n";
	return ss.str();
}


/*
* Identifies leader instructions in the instruction list.
* Leaders are the first instructions of basic blocks.
*/
std::vector<int> ControlFlowGraph::findLeaders()
{
	std::set<int> leaderSet;

	if (!_instructions.empty()) {
		leaderSet.insert(_instructions[0].offset);
	}

	for (size_t i = 0; i < _instructions.size(); ++i)
	{
		const auto& inst = _instructions[i];
		std::string op = inst.opCodeName;

		bool isBranch = IsUnconditionalBranch(op) || IsConditionalBranch(op);
		bool isTerminator = IsTerminator(op);
		bool isSwitch = (op == "switch"); 

		if (isBranch) {
			int targetOffset = ParseTargetOffset(inst.operandText);
			if (targetOffset >= 0) leaderSet.insert(targetOffset);
		}
		else if (isSwitch) {
			std::vector<int> targets = ParseSwitchTargets(inst.operandText);
			for (int t : targets) leaderSet.insert(t);
		}

		if ((isBranch || isTerminator || isSwitch) && (i + 1 < _instructions.size()))
		{
			leaderSet.insert(_instructions[i + 1].offset);
		}
	}

	return std::vector<int>(leaderSet.begin(), leaderSet.end());
}

/*
* Creates basic blocks based on the identified leaders.
* @param leaders A vector of instruction offsets that are leaders.
* #return void
*/
void ControlFlowGraph::createBlocks(const std::vector<int>& leaders) 
{
	_blocks.clear();
	_offsetToBlockIndex.clear();

	if (leaders.empty()) return;

	for (size_t i = 0; i < leaders.size(); ++i)
	{
		int startOffset = leaders[i];
		int endOffset;

		// Determine end offset:
		// If it's the last leader, end offset is the end of the instructions list.
		// Otherwise, it's the offset of the instruction just before the next leader.
		if (i == leaders.size() - 1) 
		{
			endOffset = _instructions.back().offset + _instructions.back().length; // Approximate end - first instruction after last
		}
		else
		{
			endOffset = leaders[i + 1];
		}

		BasicBlock block;
		block.id = (int)i;
		block.startOffset = startOffset;
		block.endOffset = endOffset;

		// Collect instructions belonging to this block
		for (const auto& inst : _instructions)
		{
			if (inst.offset >= startOffset && inst.offset < endOffset) 
			{
				block.instructions.push_back(inst);
			}
		}

		_blocks.push_back(block);

		// Map the start offset to the block ID for quick lookup later
		_offsetToBlockIndex[startOffset] = block.id;
	}
}

/*
* Connects edges between basic blocks based on branch instructions.
*	@return void
*/
void ControlFlowGraph::connectEdges()
{
	for (auto& block : _blocks)
	{
		if (block.instructions.empty()) continue;

		const auto& lastInst = block.instructions.back();
		std::string op = lastInst.opCodeName;

		// --- Case A: Unconditional Branch ---
		if (IsUnconditionalBranch(op)) {
			int targetOffset = ParseTargetOffset(lastInst.operandText);
			if (_offsetToBlockIndex.count(targetOffset)) {
				int targetId = _offsetToBlockIndex[targetOffset];
				EdgeType type = (targetId <= block.id) ? EdgeType::LoopBack : EdgeType::Normal;
				block.outgoingEdges.push_back({ targetId, type });
				_blocks[targetId].incomingEdges.push_back(block.id);
			}
		}

		// --- Case B: Switch Statement ---
		else if (op == "switch") {
			std::vector<int> targets = ParseSwitchTargets(lastInst.operandText);
			for (int targetOffset : targets) {
				if (_offsetToBlockIndex.count(targetOffset)) {
					int targetId = _offsetToBlockIndex[targetOffset];
					block.outgoingEdges.push_back({ targetId, EdgeType::Normal });
				}
			}


			if (block.id + 1 < (int)_blocks.size()) {
				int nextId = block.id + 1;
				block.outgoingEdges.push_back({ nextId, EdgeType::Normal });
			}
		}

		// --- Case C: Conditional Branch ---
		else if (IsConditionalBranch(op)) {
			bool isFalseCondition = (op == "brfalse" || op == "brfalse.s");
			int targetOffset = ParseTargetOffset(lastInst.operandText);

			if (_offsetToBlockIndex.count(targetOffset)) {
				int targetId = _offsetToBlockIndex[targetOffset];
				EdgeType type;
				if (targetId <= block.id) type = EdgeType::LoopBack;
				else type = isFalseCondition ? EdgeType::FalseBranch : EdgeType::TrueBranch;

				block.outgoingEdges.push_back({ targetId, type });
			}

			// Fallthrough
			if (block.id + 1 < (int)_blocks.size()) {
				int nextId = block.id + 1;
				EdgeType type = isFalseCondition ? EdgeType::TrueBranch : EdgeType::FalseBranch;
				block.outgoingEdges.push_back({ nextId, type });
			}
		}

		// --- Case D: Terminator ---
		else if (IsTerminator(op)) {
			// End of flow
		}

		// --- Case E: Regular Instruction ---
		else {
			if (block.id + 1 < (int)_blocks.size()) {
				int nextId = block.id + 1;
				block.outgoingEdges.push_back({ nextId, EdgeType::Normal });
			}
		}
	}
}


/////////////////////////////////
//	     Help Functions       //
///////////////////////////////

/*
* Determines if the given operation is an unconditional branch.
* @param op The operation code as a string.
* @return True if the operation is an unconditional branch; otherwise, false.
*/
bool ControlFlowGraph::IsUnconditionalBranch(const std::string& op)
{
	return (op == "br" || op == "br.s" || op == "leave" || op == "leave.s");
}

/*
* Determines if the given operation is a conditional branch. (if/else, switch, loops)
* @param op The operation code as a string.
* @return True if the operation is a conditional branch; otherwise, false.
*/
bool ControlFlowGraph::IsConditionalBranch(const std::string& op)
{
	return (op == "brtrue" || op == "brtrue.s" || op == "brfalse" || op == "brfalse.s" || op == "beq" || op == "beq.s" || op == "bne" || op == "bne.s" || op == "ble" || op == "ble.s" || op == "blt" || op == "blt.s" || op == "bge" || op == "bge.s" || op == "bgt" || op == "bgt.s");
}


/*
* Determines if the given operation is a terminator (end of method).
* @param op The operation code as a string.
* @return True if the operation is a terminator; otherwise, false.
*/
bool ControlFlowGraph::IsTerminator(const std::string& op)
{
	return op == "ret" || op == "throw";
}

/*
* Parses the target offset from a branch instruction operand.
* @param operand The operand string containing the target offset.
* @return The parsed target offset as an integer.
*/
int ControlFlowGraph::ParseTargetOffset(const std::string& operand) {
	std::string cleanHex = operand;

	// Remove "IL_" prefix if it exists to isolate the number
	size_t prefixPos = cleanHex.find("IL_");
	if (prefixPos != std::string::npos) {
		// Skip 3 characters: 'I', 'L', '_'
		cleanHex = cleanHex.substr(prefixPos + 3);
	}

	try {
		// IMPORTANT: The '16' argument forces Hexadecimal parsing.
		// This ensures "20" is treated as 0x20 (32 decimal), not 20 decimal.
		return std::stoi(cleanHex, nullptr, 16);
	}
	catch (...) {
		// Return -1 on failure (e.g., invalid format)
		return -1;
	}
}



/*
* Parses the list of targets from a switch operand string like "(IL_0055, IL_0062, IL_007C)"
*/
std::vector<int> ControlFlowGraph::ParseSwitchTargets(const std::string& operand)
{
	std::vector<int> targets;
	std::string temp = operand;
	if (!temp.empty() && temp.front() == '(') temp.erase(0, 1);
	if (!temp.empty() && temp.back() == ')') temp.pop_back();

	std::stringstream ss(temp);
	std::string segment;
	while (std::getline(ss, segment, ','))
	{
		size_t first = segment.find_first_not_of(' ');
		if (std::string::npos == first) continue;
		size_t last = segment.find_last_not_of(' ');
		segment = segment.substr(first, (last - first + 1));

		int offset = ParseTargetOffset(segment);
		if (offset != -1) {
			targets.push_back(offset);
		}
	}
	return targets;
}