#include "DataFlowAnalysis.h"

/*
* check if the opcode represents a definition (write) operation
* @param opcode - the opcode to check
* @return true if the opcode is a definition, false otherwise
*/
bool DataFlowAnalysis::IsDef(const std::string& opcode)
{
	std::string op = opcode;
    if (op.find("stloc") != std::string::npos)
    {
        return true; // local vars
    }
    if (op.find("starg") != std::string::npos)
    {
		return true; // arguments
    }
    if (op.find("stfld") != std::string::npos || op.find("stsfld") != std::string::npos)
    {
        return true; // fields
    }
    return false;
}



/*
* Constructor for DataFlowAnalysis
* @param cfg - the control flow graph to analyze
*/
DataFlowAnalysis::DataFlowAnalysis(const ControlFlowGraph& cfg) : _cfg(cfg)
{
    Analyze();
    PrintResults();
}

/*
* Perform data flow analysis on the control flow graph
*/
void DataFlowAnalysis::Analyze()
{
    for (const auto& block : _cfg.getBasicBlocks())
    {
        for (const auto& inst : block.instructions)
        {
            std::string varName = ExtractVariableName(inst);

            if (varName.empty())
            {
                continue;
            }

            AccessTypes type;
            if (IsDef(inst.opCodeName)) 
            {
                type = AccessTypes::Definition;
            }
            else if (IsUse(inst.opCodeName)) 
            {
                type = AccessTypes::Usage;
            }
            else
            {
                continue;
            }

            VariableAccess access;
            access.blockId = block.id;
            access.offset = inst.offset;
            access.type = type;
            access.name.varCurrentName = varName;
			access.name.varOriginalName = varName; // for now, same as current

            if (_variables.find(varName) == _variables.end()) 
            {
                _variables[varName].name.varCurrentName = varName;
            }

            if (type == AccessTypes::Definition) 
            {
                _variables[varName].def.push_back(access);
            }
            else 
            {
                _variables[varName].use.push_back(access);
            }
        }
    }
}

/*
* check if the opcode represents a usage (read) operation
* @param opcode - the opcode to check
* @return true if the opcode is a usage, false otherwise
*/
bool DataFlowAnalysis::IsUse(const std::string& opcode)
{
    std::string op = opcode;
	if (op.find("ldloc") != std::string::npos)
	{
		return true; // local vars
	}
	if (op.find("ldarg") != std::string::npos)
	{
		return true; // arguments
	}
	if (op.find("ldfld") != std::string::npos || op.find("ldsfld") != std::string::npos)
	{
		return true; // fields
	}

    return false;
}

/*
* Extract the variable name from the instruction
* @param inst - the instruction to extract from
* @return the variable name as a string
*/
std::string DataFlowAnalysis::ExtractVariableName(const DecodedInstruction& inst)
{
    std::string op = inst.opCodeName;

    if (op == "stloc.0" || op == "ldloc.0") return "loc.0";
    if (op == "stloc.1" || op == "ldloc.1") return "loc.1";
    if (op == "stloc.2" || op == "ldloc.2") return "loc.2";
    if (op == "stloc.3" || op == "ldloc.3") return "loc.3";

    if (op == "stloc.s" || op == "ldloc.s" || op == "stloc" || op == "ldloc") {
        return "loc." + inst.operandText;
    }

	if (op == "ldarg.0") return "this";  // always 'this' for instance methods
    if (op == "ldarg.1") return "arg.1";
    if (op == "ldarg.2") return "arg.2";
    if (op == "ldarg.3") return "arg.3";

    if (op == "starg.s" || op == "ldarg.s" || op == "starg" || op == "ldarg") {
        return "arg." + inst.operandText;
    }


    if (op.find("fld") != std::string::npos) {
        if (inst.operandText.empty())
        {
            return "field.unknown";
        }
        return "field." + inst.operandText;
    }

    return ""; // not a var
}

/*
* For debugging: Print the analysis results
* @return void
*/
void DataFlowAnalysis::PrintResults() const
{
    std::cout << "  --- Data Flow Report ---\n";
    for (const auto& pair : _variables)
    {
        const Variable& info = pair.second;
        std::cout << "  VAR: " << info.name.varCurrentName << "\n";

        std::cout << "    Written at (Defs): ";
        for (const auto& def : info.def) {
            std::cout << "[IL_" << std::hex << def.offset << std::dec << "] ";
        }
        std::cout << "\n";

        std::cout << "    Read at    (Uses): ";
        for (const auto& use : info.use) {
            std::cout << "[IL_" << std::hex << use.offset << std::dec << "] ";
        }
        std::cout << "\n----------------------\n";
    }
}