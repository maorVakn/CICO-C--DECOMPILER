#include "Idioms.h"
#include <iostream>
#include <algorithm> 
#include <vector>
#include <string>
#include <sstream>


std::string Idioms::popSafe()
{
    if (_stack.empty())
    {
        return "???";
    }
    std::string s = _stack.top();
    _stack.pop();
    return s;
}

// ==========================================
// Helper Functions (Generic Parsing)
// ==========================================

// Helper to determine the number of parameters strictly from the signature string
int GetParamCountFromSignature(const std::string& sig) {
    size_t openParen = sig.find('(');
    size_t closeParen = sig.rfind(')');

    // Safety check: if no parentheses found or order is wrong, assume 0
    if (openParen == std::string::npos || closeParen == std::string::npos || closeParen <= openParen)
        return 0;

    std::string paramsContent = sig.substr(openParen + 1, closeParen - openParen - 1);

    // Check if the content is empty (just whitespace)
    bool isEmpty = true;
    for (char c : paramsContent) {
        if (c != ' ') { isEmpty = false; break; }
    }
    if (isEmpty) return 0;

    // Count commas to determine number of parameters
    // Example: (int, int) -> 1 comma -> 2 parameters
    int commaCount = 0;
    for (char c : paramsContent) { if (c == ',') commaCount++; }
    return commaCount + 1;
}

// Check if a method returns void based on explicit signature only
bool IsVoidSignature(const std::string& sig) {
    return (sig.find("Void ") != std::string::npos || sig.find("void ") != std::string::npos);
}

// Extract just the method name from the full signature
std::string ExtractMethodName(const std::string& sig) {
    std::string name = sig;
    size_t doubleColon = sig.rfind("::");
    if (doubleColon != std::string::npos) name = sig.substr(doubleColon + 2);

    size_t paren = name.find('(');
    if (paren != std::string::npos) name = name.substr(0, paren);

    // Clean up dots, but keep .ctor as is
    if (name != ".ctor") {
        size_t lastDot = name.rfind('.');
        if (lastDot != std::string::npos) name = name.substr(lastDot + 1);
    }
    return name;
}

// Extract the class name from the full signature
std::string ExtractClassName(const std::string& sig) {
    size_t doubleColon = sig.rfind("::");
    if (doubleColon == std::string::npos) return "Object"; // Default fallback

    std::string beforeColon = sig.substr(0, doubleColon);
    size_t lastDot = beforeColon.rfind('.');
    if (lastDot != std::string::npos) {
        return beforeColon.substr(lastDot + 1);
    }
    return beforeColon;
}

// Generic logic to handle variable names from opcodes (e.g., ldloc.0, ldloc.s 4)
std::string CleanVariableName(const std::string& opCode, const std::string& arg) {
    std::string index;

    // Case 1: Opcode contains the index (ldloc.0)
    if (opCode.find('.') != std::string::npos && isdigit(opCode.back())) {
        size_t lastDot = opCode.find_last_of('.');
        index = opCode.substr(lastDot + 1);
    }
    // Case 2: Short form with argument (ldloc.s 4)
    else if (opCode.find(".s") != std::string::npos && !arg.empty()) {
        index = arg;
    }
    // Case 3: Explicit argument (ldloc 4)
    else if (!arg.empty()) {
        index = arg;
    }
    else {
        return "temp";
    }

    return "local_" + index;
}

// ==========================================
// Main Class Logic
// ==========================================

void Idioms::handleBinaryOp(const std::string& op) {
    if (_stack.size() < 2) return;
    std::string right = popSafe();
    std::string left = popSafe();
    _stack.push("(" + left + " " + op + " " + right + ")");
}

std::vector<std::string> Idioms::detectIdioms(const std::vector<DecodedInstruction>& instructions)
{
    std::vector<std::string> codeLines;
    while (!_stack.empty()) _stack.pop();

    for (const auto& inst : instructions)
    {
        std::string op = inst.opCodeName;
        std::string arg = inst.operandText;

        // --- Loading ---
        if (op == "nop") continue;

        else if (op == "ldarg.0") _stack.push("this");
        else if (op == "ldarg.1") _stack.push("arg_1");
        else if (op == "ldarg.2") _stack.push("arg_2");
        else if (op == "ldarg.3") _stack.push("arg_3");
        else if (op.find("ldarg") != std::string::npos) _stack.push(arg.empty() ? "arg_x" : "arg_" + arg);

        else if (op.find("ldc.i4") != std::string::npos) {
            if (op == "ldc.i4.m1") _stack.push("-1");
            else if (isdigit(op.back())) _stack.push(std::string(1, op.back()));
            else _stack.push(arg);
        }
        else if (op == "ldstr") {
            _stack.push("\"" + arg + "\"");
        }

        else if (op == "ldfld") {
            std::string obj = popSafe();
            _stack.push(obj + "." + arg);
        }

        else if (op.find("ldloc") != std::string::npos) {
            // Treat ldloca (address) as regular load for high-level representation
            _stack.push(CleanVariableName(op, arg));
        }

        // --- Math ---
        else if (op == "add") handleBinaryOp("+");
        else if (op == "sub") handleBinaryOp("-");
        else if (op == "mul") handleBinaryOp("*");
        else if (op == "div") handleBinaryOp("/");

        // --- New Object ---
        else if (op == "newobj") {
            int paramCount = GetParamCountFromSignature(arg);
            std::string className = ExtractClassName(arg);

            std::vector<std::string> paramsVec;
            for (int i = 0; i < paramCount; i++) paramsVec.push_back(popSafe());
            std::reverse(paramsVec.begin(), paramsVec.end());

            std::string args = "";
            for (size_t i = 0; i < paramsVec.size(); i++) {
                args += paramsVec[i];
                if (i < paramsVec.size() - 1) args += ", ";
            }
            _stack.push("new " + className + "(" + args + ")");
        }

        // --- Store Operations ---
        else if (op == "stfld") {
            std::string val = popSafe();
            std::string obj = popSafe();
            codeLines.push_back("    " + obj + "." + arg + " = " + val + ";");
        }
        else if (op.find("stloc") != std::string::npos) {
            std::string val = popSafe();
            std::string varName = CleanVariableName(op, arg);
            codeLines.push_back("    " + varName + " = " + val + ";");
        }

        // --- Method Calls ---
        else if (op == "call" || op == "callvirt") {
            std::string cleanName = ExtractMethodName(arg);
            int paramCount = GetParamCountFromSignature(arg);
            bool isVoid = IsVoidSignature(arg);

            // Generic Heuristics for System Functions ONLY
            // We allow these because they are part of the standard library, not user code.
            if (cleanName == "WriteLine") {
                if (paramCount == 0) paramCount = 1;
                isVoid = true;
            }
            else if (cleanName == "Concat") {
                // Stack-based guess for variadic functions
                if (paramCount < 2) {
                    if (_stack.size() >= 4) paramCount = 4;
                    else if (_stack.size() >= 3) paramCount = 3;
                    else paramCount = 2;
                }
                isVoid = false;
            }

            // Pop Arguments
            std::vector<std::string> argsList;
            for (int i = 0; i < paramCount; i++) {
                argsList.push_back(popSafe());
            }
            std::reverse(argsList.begin(), argsList.end());

            std::string argsStr = "(";
            for (size_t i = 0; i < argsList.size(); i++) {
                argsStr += argsList[i];
                if (i < argsList.size() - 1) argsStr += ", ";
            }
            argsStr += ")";

            // Logic for 'this' (Instance vs Static)
            // Rule: callvirt always requires an instance. 
            // 'call' is usually static, but logic is needed for exceptions (like ToString on structs).
            bool isInstanceCall = (op == "callvirt");

            // Heuristic correction for known static methods in System
            if (cleanName == "WriteLine" || cleanName == "Concat" || cleanName == "Sqrt") {
                isInstanceCall = false;
            }
            // Heuristic correction for known instance methods common in all .NET
            if (cleanName == "ToString") isInstanceCall = true;

            std::string fullCall;
            if (isInstanceCall) {
                std::string targetObj = popSafe(); // Pop 'this'
                fullCall = targetObj + "." + cleanName + argsStr;
            }
            else {
                fullCall = cleanName + argsStr;
            }

            if (isVoid) {
                codeLines.push_back("    " + fullCall + ";");
            }
            else {
                _stack.push(fullCall);
            }
        }

        // --- Return ---
        else if (op == "ret") {
            if (!_stack.empty()) {
                codeLines.push_back("    return " + popSafe() + ";");
            }
            else {
                codeLines.push_back("    return;");
            }
        }

        else if (op.find("conv.") != std::string::npos) {}


        else if (op == "switch") {
            std::string switchVal = popSafe(); 

            codeLines.push_back("switch (" + switchVal + ")");
            codeLines.push_back("{");
            codeLines.push_back("    // Jumps to: " + inst.operandText);
            codeLines.push_back("    // (Decompilation of cases logic requires CFG analysis)");
            codeLines.push_back("}");
            }
    }

    return codeLines;
}