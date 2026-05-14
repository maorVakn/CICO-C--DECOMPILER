#pragma once
#include <stack>
#include <string>
#include <vector>
#include "Structs.h"
#include <algorithm>

class Idioms
{
private:
	std::stack<std::string> _stack;
	
	std::string popSafe();

public:
	std::vector<std::string> detectIdioms(const std::vector<DecodedInstruction>& instructions);
	void handleBinaryOp(const std::string& op);
};