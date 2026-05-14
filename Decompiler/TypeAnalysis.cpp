#include "TypeAnalysis.h"
#include "AST.h" 
#include <sstream>
#include <algorithm>
#include <iomanip>
#include <iostream>
#include <set>
#include <cctype>

// Helper to safely pop from stack
std::string SafePop(std::stack<std::string>& stack) {
    if (stack.empty()) return "???";
    std::string val = stack.top();
    stack.pop();
    return val;
}

static std::string SimplifyExpression(const std::string& expr)
{
    // Pattern: "((a > b) == 0)" -> "(a <= b)"
    if (expr.size() > 8 && expr.substr(expr.size() - 5) == "== 0)") {
        // Remove outer wrapping: "((inner) == 0)"
        // expr = "((a op b) == 0)"
        size_t start = expr.find('(', 1); // find second (
        size_t end = expr.rfind(')', expr.size() - 6); // find ) before == 0)
        if (start != std::string::npos && end != std::string::npos && end > start) {
            std::string inner = expr.substr(start + 1, end - start - 1); // "a op b"
            if (inner.find(" > ") != std::string::npos) {
                size_t op = inner.find(" > ");
                return "(" + inner.substr(0, op) + " <= " + inner.substr(op + 3) + ")";
            }
            if (inner.find(" < ") != std::string::npos) {
                size_t op = inner.find(" < ");
                return "(" + inner.substr(0, op) + " >= " + inner.substr(op + 3) + ")";
            }
            if (inner.find(" == ") != std::string::npos) {
                size_t op = inner.find(" == ");
                return "(" + inner.substr(0, op) + " != " + inner.substr(op + 4) + ")";
            }
        }
    }
    return expr;
}

static std::string SimplifyTypeNames(const std::string& expr)
{
    static const std::vector<std::pair<std::string, std::string>> replacements = {
        { "System.Console.",   "Console."  },
        { "System.String.",    "string."   },
        { "System.Int32.",     "int."      },
        { "System.Int64.",     "long."     },
        { "System.Double.",    "double."   },
        { "System.Boolean.",   "bool."     },
        { "System.Object.",    "object."   },
        { "System.Math.",      "Math."     },
    };

    std::string result = expr;
    for (const auto& pair : replacements) {
        size_t pos = 0;
        while ((pos = result.find(pair.first, pos)) != std::string::npos) {
            result.replace(pos, pair.first.size(), pair.second);
            pos += pair.second.size();
        }
    }
    return result;
}

void TypeAnalysis::handleCall(const ResolvedToken& info, std::stack<std::string>& typeStack, std::shared_ptr<BlockNode>& currentBlock)
{
    if (!info.isValid) return;

    std::vector<std::string> args;
    for (int i = 0; i < info.paramCount; i++) {
        args.push_back(SafePop(typeStack));
    }
    std::reverse(args.begin(), args.end());

    std::string instanceObj = "";
    if (!info.isStatic) {
        instanceObj = SafePop(typeStack);
    }

    std::stringstream callStr;
    if (!info.isStatic && !instanceObj.empty()) {
        callStr << instanceObj << "." << info.name << "(";
    }
    else {
        if (!info.fullParentName.empty()) {
            callStr << info.fullParentName << ".";
        }
        callStr << info.name << "(";
    }

    for (size_t i = 0; i < args.size(); ++i) {
        callStr << args[i];
        if (i < args.size() - 1) callStr << ", ";
    }
    callStr << ")";

    if (info.name != ".ctor" && info.name != "WriteLine" && info.name != "Write" && info.name != "PrintMessage")
    {
        typeStack.push(callStr.str());
    }
    else
    {
        currentBlock->AddStatement(std::make_shared<CallStatementNode>(callStr.str()));
    }
}
std::shared_ptr<BlockNode> TypeAnalysis::analyzeMethodToAST(const std::vector<DecodedInstruction>& instructions, DotNetLoader& loader, std::string type,
    const std::vector<std::string>& localTypes)
{
    std::stack<std::string> typeStack;
    std::map<int, int>      slotVersions;
    std::map<int, std::string> activeMapping;
    std::set<std::string> usedVarNames;

    const std::vector<std::string> loopVarNames = { "i", "j", "k", "l" };
    const std::set<std::string> primitiveTypes = { "int", "string", "bool", "double", "long", "float", "char", "byte", "short", "object" };
    std::map<int, std::string> slotToLoopVar;


    auto extractSlot = [](const std::string& name, const std::string& operand) -> int {
        size_t lastDot = name.rfind('.');
        if (lastDot != std::string::npos && isdigit(name[lastDot + 1]))
            return std::stoi(name.substr(lastDot + 1));
        if (!operand.empty() && isdigit(operand[0]))
            return std::stoi(operand);
        return -1;
        };

    // Pass 1: Collect all branch targets
    std::set<uint32_t> branchTargets;
    for (const auto& inst : instructions) {
        std::string n = inst.opCodeName;
        if (n == "brfalse" || n == "brfalse.s" || n == "brtrue" || n == "brtrue.s"
            || n == "br" || n == "br.s") {
            if (inst.operandText.size() > 3) {
                uint32_t target = std::stoul(inst.operandText.substr(3), nullptr, 16);
                branchTargets.insert(target);
            }
        }
    }

    // Pass 1.5: Detect for-loop init pattern
    // stloc immediately followed by br/br.s jumping FORWARD
    // Map: conditionCheckOffset -> brOffset
    std::map<uint32_t, uint32_t> forLoopBrTargets;
    for (size_t i = 0; i + 1 < instructions.size(); i++) {
        const auto& cur = instructions[i];
        const auto& next = instructions[i + 1];
        if (cur.opCodeName.find("stloc") != std::string::npos &&
            (next.opCodeName == "br.s" || next.opCodeName == "br") &&
            next.operandText.size() > 3)
        {
            if (i == 0) continue;
            const auto& prev = instructions[i - 1];
            if (prev.opCodeName != "ldc.i4.0" && prev.operandText != "0") continue;

            uint32_t target = std::stoul(next.operandText.substr(3), nullptr, 16);
            if (target > next.offset)
                forLoopBrTargets[target] = next.offset;
        }
    }

    // Pass 2: Build AST
    auto methodBlock = std::make_shared<BlockNode>();

    struct PendingIf {
        std::shared_ptr<IfNode> node;
        uint32_t elseTarget;
        uint32_t endTarget;
        bool inElse = false;
    };
    std::stack<PendingIf> pendingIfs;
    std::stack<std::shared_ptr<BlockNode>> blockStack;
    blockStack.push(methodBlock);

    auto currentBlock = [&]() -> std::shared_ptr<BlockNode> {
        return blockStack.top();
        };

    for (size_t idx = 0; idx < instructions.size(); idx++) {
        const auto& inst = instructions[idx];

        // Close pending if/else blocks
        if (!pendingIfs.empty()) {
            auto& pending = pendingIfs.top();
            if (!pending.inElse && inst.offset == pending.elseTarget) {
                pending.inElse = true;
                pending.node->falseBlock = std::make_shared<BlockNode>();
                blockStack.pop();
                blockStack.push(pending.node->falseBlock);
            }
            else if (pending.inElse && inst.offset == pending.endTarget) {
                blockStack.pop();
                pendingIfs.pop();
            }
        }

        auto it = OpCodeTable.find(inst.opCodeValue);
        if (it == OpCodeTable.end()) continue;

        std::string name = inst.opCodeName;
        std::string operand = inst.operandText;

        // Method calls
        if (it->second.operandType == OperandType::InlineMethod ||
            it->second.operandType == OperandType::InlineTok ||
            name == "call" || name == "callvirt" || name == "newobj")
        {
            ResolvedToken info = loader.ResolveToken(inst.token);
            if (info.isValid) {
                if (name == "newobj") {
                    std::vector<std::string> args;
                    for (int i = 0; i < info.paramCount; i++)
                        args.push_back(SafePop(typeStack));
                    std::reverse(args.begin(), args.end());
                    std::stringstream ss;
                    ss << "new " << (info.fullParentName.empty() ? "UnknownType" : info.fullParentName) << "(";
                    for (size_t i = 0; i < args.size(); ++i)
                        ss << args[i] << (i < args.size() - 1 ? ", " : "");
                    ss << ")";
                    typeStack.push(ss.str());
                }
                else {
                    std::vector<std::string> args;
                    for (int i = 0; i < info.paramCount; i++)
                        args.push_back(SafePop(typeStack));
                    std::reverse(args.begin(), args.end());

                    std::string callStr;
                    bool isGetter = (info.name.find("get_") == 0);
                    bool isSetter = (info.name.find("set_") == 0);

                    std::string target = info.isStatic ?
                        (info.fullParentName.empty() ? "" : info.fullParentName) :
                        SafePop(typeStack);

                    if (isGetter) {
                        callStr = (target.empty() ? "" : target + ".") + info.name.substr(4);
                    }
                    else if (isSetter) {
                        std::string value = args.empty() ? "null" : args[0];
                        callStr = (target.empty() ? "" : target + ".") + info.name.substr(4) + " = " + value;
                    }
                    else {
                        callStr = (target.empty() ? "" : target + ".") + info.name + "(";
                        for (size_t i = 0; i < args.size(); ++i)
                            callStr += args[i] + (i < args.size() - 1 ? ", " : "");
                        callStr += ")";
                    }
                    // --------------------------------------

                    bool isVoid = (info.returnType == "System.Void" || info.returnType == "void" ||
                        isSetter || 
                        info.name.find("Resize") != std::string::npos ||
                        info.name.find("Move") != std::string::npos ||
                        info.name == ".ctor");

                    bool isConsoleWrite = (info.fullParentName == "System.Console" &&
                        info.name.find("Write") != std::string::npos);
                    bool isEmptyNonSystem = (info.returnType.empty() &&
                        info.fullParentName.find("System.") == std::string::npos);

                    if (info.name == ".ctor") continue;
                    else if (isVoid || isConsoleWrite || isEmptyNonSystem)
                        currentBlock()->AddStatement(std::make_shared<CallStatementNode>(callStr));
                    else
                        typeStack.push(callStr);
                }
            }
            else {
                typeStack.push(name + "_UnknownToken_" + std::to_string(inst.token) + "()");
            }
        }
        // Load instructions
        else if (name.find("ld") == 0) {
            if (name == "ldfld") { typeStack.push(SafePop(typeStack) + "." + operand); }
            else if (name == "ldsfld") { typeStack.push(operand); }
            else if (name == "ldnull") { typeStack.push("null"); }
            else if (name == "ldstr") { typeStack.push(operand); }
            else if (name.find("ldc.i4") != std::string::npos) {
                size_t d = name.rfind('.');
                if (d != std::string::npos && isdigit(name[d + 1]))
                    typeStack.push(name.substr(d + 1));
                else
                    typeStack.push(operand);
            }
            else if (name.find("ldarg") != std::string::npos) {
                if (name == "ldarg.0") typeStack.push("this");
                else if (name == "ldarg.1") typeStack.push("arg1");
                else if (name == "ldarg.2") typeStack.push("arg2");
                else if (name == "ldarg.3") typeStack.push("arg3");
                else {
                    size_t d = name.rfind('.');
                    if (d != std::string::npos && isdigit(name[d + 1]))
                        typeStack.push("arg" + name.substr(d + 1));
                    else
                        typeStack.push("arg_" + operand);
                }
            }
            else if (name.find("ldloc") != std::string::npos) {
                int slot = extractSlot(name, operand);
                typeStack.push(activeMapping.count(slot) ? activeMapping[slot] : "var" + std::to_string(slot));
            }
            else { typeStack.push("UNKNOWN_VAL"); }
        }
        // Store instructions
        else if (name.find("st") == 0) {
            if (name == "stfld") {
                std::string val = SafePop(typeStack);
                std::string obj = SafePop(typeStack);
                currentBlock()->AddStatement(std::make_shared<AssignmentNode>(obj + "." + operand, val));
            }
            else {
                // Store instructions
                int slot = extractSlot(name, operand);
                std::string val = SafePop(typeStack);
                slotVersions[slot]++;

                std::string uniqueName;
                if (slotVersions[slot] > 1 && activeMapping.count(slot)) {
                    uniqueName = activeMapping[slot];
                }
                else if (slotToLoopVar.count(slot)) {
                    uniqueName = slotToLoopVar[slot];
                }
                else if (slotVersions[slot] == 1 && slot >= 0 && (size_t)slot < localTypes.size() && !localTypes[slot].empty()) {
                    std::string typeName = localTypes[slot];
                    size_t lastDot = typeName.rfind('.');
                    std::string shortType = (lastDot != std::string::npos) ? typeName.substr(lastDot + 1) : typeName;
                    if (primitiveTypes.find(shortType) == primitiveTypes.end() && !shortType.empty() && isalpha((unsigned char)shortType[0])) {
                        std::string base = shortType;
                        base[0] = (char)tolower((unsigned char)base[0]);
                        std::string cand = base;
                        int suffix = 1;
                        while (usedVarNames.count(cand)) { cand = base + std::to_string(suffix++); }
                        uniqueName = cand;
                        usedVarNames.insert(uniqueName);
                    }
                    else uniqueName = "var" + std::to_string(slot);
                }
                else uniqueName = "var" + std::to_string(slot);

                if (uniqueName == "var" + std::to_string(slot) && val == "0") {
                    // New loop variable
                    int loopVarCount = (int)slotToLoopVar.size();
                    if (loopVarCount < (int)loopVarNames.size()) {
                        uniqueName = loopVarNames[loopVarCount];
                        slotToLoopVar[slot] = uniqueName;
                    }
                }

                activeMapping[slot] = uniqueName;
                bool isFirstAssignment = (slotVersions[slot] == 1);
                bool hasTypeInfo = (slot >= 0 && (size_t)slot < localTypes.size() && !localTypes[slot].empty() && localTypes[slot] != "var");
                if (isFirstAssignment && hasTypeInfo)
                    currentBlock()->AddStatement(std::make_shared<VariableDeclarationNode>(localTypes[slot], uniqueName, val));
                else
                    currentBlock()->AddStatement(std::make_shared<AssignmentNode>(uniqueName, val));
            }
        }
        // Conditional branches
        else if (name == "brtrue" || name == "brtrue.s" ||  name == "brfalse" || name == "brfalse.s")
        {
            std::string cond = SafePop(typeStack);
            bool isBrFalse = (name.find("false") != std::string::npos);
            uint32_t targetOffset = std::stoul(operand.substr(3), nullptr, 16);

            if (targetOffset < inst.offset) {
                // BACKWARD = loop

                // Find closest for-loop conditionCheckOffset inside [targetOffset, inst.offset]
                uint32_t thisCheckOffset = 0;
                uint32_t thisBrOffset = 0;
                uint32_t closestDist = UINT32_MAX;
                for (auto& pair : forLoopBrTargets) {
                    uint32_t co = pair.first;
                    if (co > targetOffset && co <= inst.offset) {
                        uint32_t dist = inst.offset - co;
                        if (dist < closestDist) {
                            closestDist = dist;
                            thisCheckOffset = co;
                            thisBrOffset = pair.second;
                        }
                    }
                }

                bool isForLoop = (thisCheckOffset != 0);
                std::string condition = isBrFalse ? ("!(" + cond + ")") : cond;

                if (isForLoop) {
                    auto& stmts = currentBlock()->statements;

                    // Find the br.s instruction index
                    size_t brInstIdx = 0;
                    for (size_t i = 0; i < instructions.size(); i++) {
                        if (instructions[i].offset == thisBrOffset) { brInstIdx = i; break; }
                    }

                    // Init slot = stloc just before br.s
                    int initSlot = -1;
                    if (brInstIdx > 0)
                        initSlot = extractSlot(instructions[brInstIdx - 1].opCodeName,
                            instructions[brInstIdx - 1].operandText);



                    // Find init in stmts: find assignment with expression "0" matching initSlot name
                    int initIdx = -1;
                    std::string expectedInitName = slotToLoopVar.count(initSlot)
                        ? slotToLoopVar[initSlot]
                        : "var" + std::to_string(initSlot);

                    for (size_t i = 0; i < brInstIdx && initIdx < 0; i++) {
                        const auto& ci = instructions[i];
                        if (ci.opCodeName.find("stloc") == std::string::npos) continue;
                        if (extractSlot(ci.opCodeName, ci.operandText) != initSlot) continue;
                        if (i == 0) continue;
                        const auto& pi = instructions[i - 1];
                        if (pi.opCodeName != "ldc.i4.0" && pi.operandText != "0") continue;

                        // Found init instruction - find matching stmt by name
                        for (int j = 0; j < (int)stmts.size() && initIdx < 0; j++) {
                            auto* a = dynamic_cast<AssignmentNode*>(stmts[j].get());
                            auto* v = dynamic_cast<VariableDeclarationNode*>(stmts[j].get());
                            if (a && a->expression == "0" && a->target == expectedInitName)
                                initIdx = j;
                            else if (v && v->initializer == "0" && v->varName == expectedInitName)
                                initIdx = j;
                            auto* f = dynamic_cast<ForNode*>(stmts[j].get());
                            if (f) initIdx = j;
                        }
                    }

                    // Build init string
                    std::string initStmt = "";
                    std::string initTarget = "";
                    if (initIdx >= 0) {
                        auto* a = dynamic_cast<AssignmentNode*>(stmts[initIdx].get());
                        auto* v = dynamic_cast<VariableDeclarationNode*>(stmts[initIdx].get());
                        if (a) {
                            initStmt = a->target + " = " + a->expression;
                            initTarget = a->target;
                        }
                        else if (v) {
                            initStmt = v->typeName + " " + v->varName + " = " + v->initializer;
                            initTarget = v->varName;
                        }
                        else {
                            // Absorbed into inner ForNode - reconstruct
                            std::string varName = (initSlot >= 0 && initSlot < (int)loopVarNames.size())
                                ? loopVarNames[initSlot]
                                : "var" + std::to_string(initSlot);
                            initStmt = varName + " = 0";
                            initTarget = varName;
                        }
                    }

                    // Increment = statement that assigns to initTarget (search from end)
                    std::string incrementStmt = "";
                    for (int si = (int)stmts.size() - 1; si >= 0 && incrementStmt.empty(); si--) {
                        auto* a = dynamic_cast<AssignmentNode*>(stmts[si].get());
                        auto* v = dynamic_cast<VariableDeclarationNode*>(stmts[si].get());
                        if (a && !initTarget.empty() && a->target == initTarget)
                            incrementStmt = a->target + " = " + a->expression;
                        else if (v && !initTarget.empty() && v->varName == initTarget)
                            incrementStmt = v->varName + " = " + v->initializer;
                    }

                    // Resolve condition to actual expression (search backwards for assignment to cond)
                    std::string resolvedCond = condition;
                    for (int si = (int)stmts.size() - 1; si >= 0; si--) {
                        auto* a = dynamic_cast<AssignmentNode*>(stmts[si].get());
                        auto* v = dynamic_cast<VariableDeclarationNode*>(stmts[si].get());
                        if (a && a->target == cond) {
                            resolvedCond = isBrFalse ? ("!(" + a->expression + ")") : a->expression;
                            break;
                        }
                        if (v && v->varName == cond) {
                            resolvedCond = isBrFalse ? ("!(" + v->initializer + ")") : v->initializer;
                            break;
                        }
                    }
                    resolvedCond = SimplifyExpression(resolvedCond);

                    auto forNode = std::make_shared<ForNode>(initStmt, resolvedCond, incrementStmt);

                    // Body: from bodyStart to end-2
                    int bodyStart = (initIdx >= 0) ? initIdx : 0;
                    {
                        auto* a = dynamic_cast<AssignmentNode*>(stmts[bodyStart].get());
                        auto* v = dynamic_cast<VariableDeclarationNode*>(stmts[bodyStart].get());
                        if (a || v) bodyStart++; // skip init; ForNode carries it
                    }

                    for (int i = bodyStart; i + 2 < (int)stmts.size(); i++) {
                        auto* a = dynamic_cast<AssignmentNode*>(stmts[i].get());
                        if (a && !initTarget.empty() && a->target == initTarget) continue;
                        forNode->body->AddStatement(stmts[i]);
                    }

                    // Keep outer stmts before initIdx, append forNode
                    if (initIdx >= 0)
                        stmts.erase(stmts.begin() + initIdx, stmts.end());
                    else
                        stmts.clear();
                    stmts.push_back(forNode);
                }
                else {
                    // Regular while loop
                    auto& stmts = currentBlock()->statements;
                    std::string whileCond = condition;
                    for (int si = (int)stmts.size() - 1; si >= 0; si--) {
                        auto* a = dynamic_cast<AssignmentNode*>(stmts[si].get());
                        auto* v = dynamic_cast<VariableDeclarationNode*>(stmts[si].get());
                        if (a && a->target == cond) {
                            whileCond = isBrFalse ? ("!(" + a->expression + ")") : a->expression;
                            break;
                        }
                        if (v && v->varName == cond) {
                            whileCond = isBrFalse ? ("!(" + v->initializer + ")") : v->initializer;
                            break;
                        }
                    }
                    whileCond = SimplifyExpression(whileCond);
                    auto whileNode = std::make_shared<WhileNode>(whileCond);

                    // Find where the while body starts by locating targetOffset in instructions
                    // and counting statements added before that point
                    int bodyStart = 0;
                    {
                        // Find the br.s that jumps forward to the while condition check
                        // The stloc just before it is the while init
                        for (size_t i = 0; i + 1 < instructions.size(); i++) {
                            const auto& ci = instructions[i];
                            const auto& ni = instructions[i + 1];
                            if (ci.opCodeName.find("stloc") == std::string::npos) continue;
                            if (ni.opCodeName != "br" && ni.opCodeName != "br.s") continue;
                            if (ni.operandText.size() <= 3) continue;
                            uint32_t fwdTarget = std::stoul(ni.operandText.substr(3), nullptr, 16);
                            if (fwdTarget <= ni.offset) continue; // must be forward
                            // The br.s must jump to somewhere >= targetOffset
                            // (the while condition is after the body)
                            if (fwdTarget < targetOffset) continue;

                            // Found the while init stloc - find FIRST assignment of this slot in stmts
                            int initSlotWhile = extractSlot(ci.opCodeName, ci.operandText);
                            for (int j = 0; j < (int)stmts.size(); j++) {
                                auto* a = dynamic_cast<AssignmentNode*>(stmts[j].get());
                                if (!a) continue;
                                // Find first assignment whose slot matches initSlotWhile
                                // by checking slotVersions - first assignment has version 1
                                // We can check: is this the var with slotVersions[initSlotWhile]==1?
                                std::string firstVarName = "var" + std::to_string(initSlotWhile);
                                // version 1 has no suffix, version 2+ has _2, _3...
                                if (a->target == firstVarName ||
                                    (slotToLoopVar.count(initSlotWhile) &&
                                        a->target == slotToLoopVar[initSlotWhile])) {
                                    bodyStart = j;
                                    break;
                                }
                            }
                            break;
                        }

                        if (bodyStart > (int)stmts.size() - 1)
                            bodyStart = (int)stmts.size() - 1;
                        if (bodyStart < 0) bodyStart = 0;
                    }

                    // Cap to valid range
                    if (bodyStart > (int)stmts.size() - 1)
                        bodyStart = 0;

                    currentBlock()->AddStatement(whileNode);

                    // Body = from bodyStart to end-2 (exclude condition var assignment)
                    for (int i = bodyStart; i + 1 < (int)stmts.size(); i++) {
                        whileNode->body->AddStatement(stmts[i]);
                    }

                    // Keep stmts before bodyStart, remove the rest (including condition var)
                    stmts.erase(stmts.begin() + bodyStart, stmts.end());
                }
            }
            else {
                // FORWARD = if/else
                uint32_t elseOffset = targetOffset;
                uint32_t endOffset = elseOffset;

                for (size_t i = idx + 1; i < instructions.size(); i++) {
                    if (instructions[i].offset >= elseOffset) break;
                    if ((instructions[i].opCodeName == "br" || instructions[i].opCodeName == "br.s")
                        && instructions[i].operandText.size() > 3)
                        endOffset = std::stoul(instructions[i].operandText.substr(3), nullptr, 16);
                }

                // Resolve if condition
                std::string ifCond = cond;
                auto& curStmts = currentBlock()->statements;
                if (!curStmts.empty()) {
                    auto* a = dynamic_cast<AssignmentNode*>(curStmts.back().get());
                    if (a && a->target == cond) {
                        ifCond = a->expression;
                        curStmts.pop_back(); // remove temp variable
                    }
                }
                ifCond = isBrFalse ? ifCond : ("!(" + ifCond + ")");
                ifCond = SimplifyExpression(ifCond);
                auto ifNode = std::make_shared<IfNode>(ifCond);

                currentBlock()->AddStatement(ifNode);

                PendingIf pending;
                pending.node = ifNode;
                pending.elseTarget = elseOffset;
                pending.endTarget = endOffset;
                pending.inElse = false;
                pendingIfs.push(pending);
                blockStack.push(ifNode->trueBlock);
            }
        }
        // Unconditional branch - skip silently
        else if (name == "br" || name == "br.s") {
            continue;
        }
        // Switch
        else if (name == "switch") {
            std::string val = SafePop(typeStack);

            std::vector<uint32_t> caseOffsets;
            {
                size_t start = operand.find('(');
                size_t end = operand.rfind(')');
                if (start != std::string::npos && end != std::string::npos) {
                    std::string inner = operand.substr(start + 1, end - start - 1);
                    std::stringstream ss(inner);
                    std::string token;
                    while (std::getline(ss, token, ',')) {
                        while (!token.empty() && token[0] == ' ') token = token.substr(1);
                        if (token.size() > 3 && token.substr(0, 3) == "IL_")
                            caseOffsets.push_back(std::stoul(token.substr(3), nullptr, 16));
                    }
                }
            }

            // Default offset = br.s right after switch
            uint32_t defaultOffset = 0;
            if (idx + 1 < instructions.size()) {
                const auto& ni = instructions[idx + 1];
                if ((ni.opCodeName == "br" || ni.opCodeName == "br.s") && ni.operandText.size() > 3)
                    defaultOffset = std::stoul(ni.operandText.substr(3), nullptr, 16);
            }
            uint32_t switchEndOffset = defaultOffset;

            // Extract base value from val: "(var3 - 4)" -> 4
            int baseValue = 0;
            {
                size_t minus = val.rfind(" - ");
                if (minus != std::string::npos) {
                    std::string baseStr = val.substr(minus + 3);
                    while (!baseStr.empty() && baseStr.back() == ')') baseStr.pop_back();
                    try { baseValue = std::stoi(baseStr); }
                    catch (...) {}
                }
            }

            // Build map: caseOffset -> list of case values
            std::map<uint32_t, std::vector<int>> offsetToCases;
            for (size_t ci = 0; ci < caseOffsets.size(); ci++) {
                if (caseOffsets[ci] != defaultOffset)
                    offsetToCases[caseOffsets[ci]].push_back((int)ci + baseValue);
            }

            // Extract switch variable name (remove arithmetic)
            std::string switchVar = val;
            {
                size_t minus = val.rfind(" - ");
                if (minus != std::string::npos)
                    switchVar = val.substr(0, minus);
                while (!switchVar.empty() && switchVar.front() == '(') switchVar = switchVar.substr(1);
                while (!switchVar.empty() && switchVar.back() == ')') switchVar.pop_back();
            }

            auto switchNode = std::make_shared<SwitchNode>(switchVar);

            // For each unique case offset, collect its statements
            for (auto& kv : offsetToCases) {
                uint32_t caseOffset = kv.first;

                auto caseNode = std::make_shared<SwitchCaseNode>(kv.second);

                // Walk instructions for this case
                bool inCase = false;
                for (size_t i = idx + 2; i < instructions.size(); i++) {
                    const auto& ci = instructions[i];
                    if (ci.offset == caseOffset) inCase = true;
                    if (!inCase) continue;
                    // Stop at end of switch or at next case
                    if (ci.offset == switchEndOffset) break;
                    if (ci.offset != caseOffset && offsetToCases.count(ci.offset)) break;
                    // Skip br.s to end
                    if ((ci.opCodeName == "br" || ci.opCodeName == "br.s") &&
                        ci.operandText.size() > 3) {
                        uint32_t t = std::stoul(ci.operandText.substr(3), nullptr, 16);
                        if (t == switchEndOffset) break;
                    }
                    // Process instruction into caseNode->body using typeStack
                    if (ci.opCodeName == "ldstr") {
                        typeStack.push(ci.operandText);
                    }
                    else if (ci.opCodeName == "call" || ci.opCodeName == "callvirt") {
                        ResolvedToken info = loader.ResolveToken(ci.token);
                        if (info.isValid) {
                            std::vector<std::string> args;
                            for (int p = 0; p < info.paramCount; p++)
                                args.push_back(SafePop(typeStack));
                            std::reverse(args.begin(), args.end());
                            std::string callStr = (info.fullParentName.empty() ? "" : info.fullParentName + ".") + info.name + "(";
                            for (size_t a = 0; a < args.size(); ++a)
                                callStr += args[a] + (a < args.size() - 1 ? ", " : "");
                            callStr += ")";
                            caseNode->body->AddStatement(std::make_shared<CallStatementNode>(callStr));
                        }
                    }
                }

                switchNode->cases.push_back(caseNode);
            }

            currentBlock()->AddStatement(switchNode);

            // Skip all switch instructions
            while (idx + 1 < instructions.size() &&
                instructions[idx + 1].offset < switchEndOffset)
                idx++;
        }
        // Arithmetic and comparison
        else if (name == "add" || name == "sub" || name == "mul" || name == "div" || name == "rem" || name == "clt" || name == "cgt" || name == "ceq")
        {
            std::string right = SafePop(typeStack);
            std::string left = SafePop(typeStack);
            std::string opSymbol = " op ";
            if (name == "add") opSymbol = " + ";
            if (name == "sub") opSymbol = " - ";
            if (name == "mul") opSymbol = " * ";
            if (name == "div") opSymbol = " / ";
            if (name == "ceq") opSymbol = " == ";
            if (name == "cgt") opSymbol = " > ";
            if (name == "clt") opSymbol = " < ";
            if (name == "rem") opSymbol = " % ";
            typeStack.push("(" + left + opSymbol + right + ")");
        }
        else if (name == "dup") {
            if (!typeStack.empty()) typeStack.push(typeStack.top());
        }
        else if (name == "pop") {
            SafePop(typeStack);
        }
        // Return
        else if (name == "ret") {
            if (type == "void" || type == "System.Void") continue;
            if (!typeStack.empty())
                currentBlock()->AddStatement(std::make_shared<ReturnNode>(SafePop(typeStack)));
            else
                currentBlock()->AddStatement(std::make_shared<ReturnNode>());
        }
    }

    return methodBlock;
}
uint32_t TypeAnalysis::decompressMetadataInt(const std::vector<char>& blob, uint32_t& offset)
{
    uint8_t b1 = (uint8_t)blob[offset++];
    if ((b1 & 0x80) == 0) return b1;
    uint8_t b2 = (uint8_t)blob[offset++];
    if ((b1 & 0x40) == 0) return ((b1 & 0x3F) << 8) | b2;
    uint8_t b3 = (uint8_t)blob[offset++];
    uint8_t b4 = (uint8_t)blob[offset++];
    return ((b1 & 0x1F) << 24) | (b2 << 16) | (b3 << 8) | b4;
}

uint32_t TypeAnalysis::decompressMetadataInt2(const std::vector<uint8_t>& data, uint32_t& offset) {
    uint8_t b1 = data[offset++];
    if ((b1 & 0x80) == 0) return b1;

    uint8_t b2 = data[offset++];
    if ((b1 & 0xC0) == 0x80) return ((b1 & 0x3F) << 8) | b2;

    return b1;
}

std::string TypeAnalysis::getCSharpTypeName(const ElementType& type) const
{
    switch (type)
    {
    case ElementType::VOID:    return "void";
    case ElementType::BOOLEAN: return "bool";
    case ElementType::I4:      return "int";
    case ElementType::STRING:  return "string";
    case ElementType::R8:      return "double";
    default:
    {
        std::string msg = "var /* DBUG: code 0x" + std::to_string((int)type) + " */";
        return msg;
    }
    }
}

std::vector<std::string> TypeAnalysis::buildMethodSignature(const MethodDefEntry& method, DotNetLoader& loader, int id)
{
    std::stringstream ss;
    std::string returnTypeName = "";

    if (method.flags & 0x0006) ss << "public ";
    else if (method.flags & 0x0001) ss << "private ";

    if (method.flags & 0x0010) ss << "static ";
    if (method.flags & 0x0040) ss << "virtual ";

    const std::vector<uint8_t>& blob = method.signature.value;

    if (blob.empty()) return { ss.str() + "void " + method.name + "()", "void" };

    uint32_t offset = 0;
    uint8_t callConv = blob[offset++];
    uint32_t paramCount = blob[offset++];

    bool isConstructor = (method.name == ".ctor");
    std::string methodName = method.name;

    uint8_t retRawType = blob[offset++];
    ElementType retET = static_cast<ElementType>(retRawType);

    returnTypeName = getCSharpTypeName(retET);

    if (isConstructor) {
        // Constructor - use just the class name (no return type)
        methodName = loader.FindParentTypeNameForMethod(id);
        if (methodName.empty()) {
            methodName = "UnknownClass";
        }
        returnTypeName = "void";
        
        // For constructors, don't add return type since constructors don't have return types
        ss << methodName << "(";
    } else {
        ss << returnTypeName << " " << methodName << "(";
    }

    for (uint32_t i = 0; i < paramCount; ++i) {
        if (offset < blob.size()) {
            uint8_t rawType = blob[offset++];
            ElementType pType = static_cast<ElementType>(rawType);

            if (pType == ElementType::SZARRAY) {
                ElementType elementType = static_cast<ElementType>(blob[offset++]);
                ss << getCSharpTypeName(elementType) << "[]";
            }
            else if (rawType == 0x12 || rawType == 0x11 || rawType == 0x18) {
                uint32_t token = decompressMetadataInt2(blob, offset);
                uint32_t realToken = decodeMetadataToken(token);
                auto resolved = loader.ResolveToken(realToken);
                ss << (resolved.isValid ? resolved.name : "UnknownType");
            }
            else {
                ss << getCSharpTypeName(pType);
            }

            ss << " arg" << i + 1;
            if (i < paramCount - 1) ss << ", ";
        }
    }

    ss << ")";

    return { ss.str(), returnTypeName };
}

uint32_t TypeAnalysis::decodeMetadataToken(uint32_t val)
{
    uint32_t tag = val & 0x03;
    uint32_t idx = val >> 2;

    switch (tag) {
    case 0: return 0x02000000 | idx; // TypeDef
    case 1: return 0x01000000 | idx; // TypeRef
    case 2: return 0x1B000000 | idx; // TypeSpec
    default: return 0;
    }
}