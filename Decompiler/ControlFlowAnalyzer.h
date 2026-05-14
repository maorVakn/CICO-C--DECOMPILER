#pragma once
#include <vector>
#include <set>
#include <map>
#include <string>
#include <queue>
#include "Structs.h"

// Defines the type of control flow structure starting at a specific block
enum class BlockType {
    Sequence,   // Standard linear flow
    If,         // A conditional branch (2 outgoing edges)
    Loop,       // A loop header (detected by back-edges)
    Switch      // A multi-way branch (>2 outgoing edges)
};

struct BlockAnalysisInfo
{
    int id;
    std::set<int> dominators;
    int immediateDominator = -1;
    std::vector<int> loopChildren;

    // --- New Fields for Conditional Analysis ---
    BlockType type = BlockType::Sequence;

    // The ID of the block where the control flow merges back together
    // (e.g., the code immediately following an if/else block)
    int followNodeId = -1;

    // For switch statements: list of target block IDs
    std::vector<int> switchCases;
};

class ControlFlowAnalyzer
{
private:
    const std::vector<BasicBlock>& blocks;
    std::map<int, BlockAnalysisInfo> info;
    std::map<int, std::vector<int>> predecessorsMap;

    void buildPredecessorsMap();

    /* * Helper function to find the first common block reachable from two different branches.
     * Used to determine where an IF statement concludes.
     */
    int findMergePoint(int branchA, int branchB);

public:
    ControlFlowAnalyzer(const std::vector<BasicBlock>& cfg);

    void calculateDominators();

    void findLoops();

    /* * Analyzes the graph to detect If-Else and Switch structures.
     * Populates the 'type', 'followNodeId', and 'switchCases' fields.
     */
    void findConditionals();

    bool isTerminalBlock(int blockId, std::set<int>& visited);

    // Getter to access analysis results from other classes (like ASTBuilder)
    const std::map<int, BlockAnalysisInfo>& getAnalysisInfo() const { return info; }

    bool dominates(int blockA, int blockB);
};