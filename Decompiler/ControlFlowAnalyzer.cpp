#include "ControlFlowAnalyzer.h"
#include <queue>
#include <algorithm>
#include <iterator>
#include <iostream>



/* * Initializes the Control Flow Analyzer with the given Control Flow Graph.
 * @param cfg The vector of BasicBlocks representing the graph.
 */
ControlFlowAnalyzer::ControlFlowAnalyzer(const std::vector<BasicBlock>& cfg) : blocks(cfg)
{
    for (const auto& block : blocks)
    {
        BlockAnalysisInfo bi;
        bi.id = block.id;
        info[block.id] = bi;
    }
}

/* * Constructs a map where the key is a block ID and the value is a list of predecessor block IDs.
 * Used to traverse the graph backwards.
 * @return void
 */
void ControlFlowAnalyzer::buildPredecessorsMap()
{
    predecessorsMap.clear();
    for (const auto& block : blocks)
    {
        for (const auto& edge : block.outgoingEdges)
        {
            predecessorsMap[edge.targetBlockId].push_back(block.id);
        }
    }
}

/* * Calculates the dominator set for each block using an iterative data-flow algorithm.
 * Also identifies the immediate dominator for each block.
 * @return void
 */
void ControlFlowAnalyzer::calculateDominators()
{
    buildPredecessorsMap();

    if (blocks.empty())
    {
        return;
    }

    int entryId = blocks[0].id;

    info[entryId].dominators.insert(entryId); // The first block dominates only itself

    // Initialize all other blocks to be dominated by all blocks
    std::set<int> allBlockIds;
    for (const auto& b : blocks) allBlockIds.insert(b.id);

    for (size_t i = 1; i < blocks.size(); ++i)
    {
        info[blocks[i].id].dominators = allBlockIds;
    }

    // Iterative algorithm
    bool changed = true;
    while (changed)
    {
        changed = false;

        for (size_t i = 1; i < blocks.size(); ++i)
        {
            int currentId = blocks[i].id;

            std::vector<int>& preds = predecessorsMap[currentId];

            if (preds.empty())
            {
                continue;
            }

            std::set<int> newDoms;
            bool firstPred = true;

            for (int pId : preds)
            {
                if (info.find(pId) == info.end())
                {
                    continue;
                }

                if (firstPred)
                {
                    newDoms = info[pId].dominators;
                    firstPred = false;
                }
                else
                {
                    std::set<int> temp;
                    std::set_intersection(
                        newDoms.begin(), newDoms.end(),
                        info[pId].dominators.begin(), info[pId].dominators.end(),
                        std::inserter(temp, temp.begin())
                    );
                    newDoms = temp;
                }
            }

            newDoms.insert(currentId);

            if (newDoms != info[currentId].dominators)
            {
                info[currentId].dominators = newDoms;
                changed = true;
            }
        }
    }

    // Calculate Immediate Dominators
    for (auto& pair : info)
    {
        int myId = pair.first;
        auto& myDoms = pair.second.dominators;

        if (myId == entryId)
        {
            continue;
        }

        int maxDomsCount = -1;
        int candidateId = -1;

        for (int domId : myDoms)
        {
            if (domId == myId)
            {
                continue;
            }

            int setSize = (int)info[domId].dominators.size();
            if (setSize > maxDomsCount)
            {
                maxDomsCount = setSize;
                candidateId = domId;
            }
        }
        pair.second.immediateDominator = candidateId;
    }
}

/* * Checks if one block dominates another.
 * @param blockA The potential dominator block ID.
 * @param blockB The target block ID.
 * @return True if blockA dominates blockB, otherwise false.
 */
bool ControlFlowAnalyzer::dominates(int blockA, int blockB)
{
    if (info.find(blockB) == info.end())
    {
        return false;
    }
    const auto& doms = info[blockB].dominators;
    return doms.find(blockA) != doms.end();
}

/* * Identifies loops in the CFG by detecting back-edges (edges to dominators).
 * Also computes the natural loop body for each detected loop.
 * @return void
 */
void ControlFlowAnalyzer::findLoops()
{
    for (const auto& block : blocks)
    {
        for (const auto& edge : block.outgoingEdges)
        {
            int headerId = edge.targetBlockId; // Header
            int latchId = block.id;            // Latch (End of loop)

            // Check if this is a back-edge (Target dominates Source)
            if (dominates(headerId, latchId))
            {
                BlockAnalysisInfo& headerInfo = info[headerId];

                // Algorithm to find the "Natural Loop" body
                // Traverse backwards from the Latch until reaching the Header
                std::vector<int> loopBody;
                std::queue<int> workList;
                std::set<int> visited;

                loopBody.push_back(headerId);
                visited.insert(headerId);

                if (latchId != headerId) // If not a self-loop
                {
                    workList.push(latchId);
                    visited.insert(latchId);
                    loopBody.push_back(latchId);
                }

                while (!workList.empty())
                {
                    int current = workList.front();
                    workList.pop();

                    for (int pred : predecessorsMap[current])
                    {
                        if (visited.find(pred) == visited.end())
                        {
                            visited.insert(pred);
                            loopBody.push_back(pred);
                            workList.push(pred);
                        }
                    }
                }

                headerInfo.loopChildren = loopBody;

                std::cout << "Loop Detected! Header: " << headerId
                    << " contains " << loopBody.size() << " blocks." << std::endl;
            }
        }
    }
}


/* * Finds the first common block reachable from two different branches using BFS.
 * @param branchA The starting block ID of the first branch (e.g., True path).
 * @param branchB The starting block ID of the second branch (e.g., False path).
 * @return The ID of the merge block, or -1 if no common merge point is found.
 */
int ControlFlowAnalyzer::findMergePoint(int branchA, int branchB)
{
    // Step 1: Map all blocks reachable from branchA
    std::set<int> reachableFromA;
    std::queue<int> q;

    q.push(branchA);
    reachableFromA.insert(branchA);

    while (!q.empty())
    {
        int currId = q.front();
        q.pop();

        // Safety break to prevent infinite loops in complex graphs
        if (reachableFromA.size() > 2000) break;

        // Find the block object to get its outgoing edges
        for (const auto& b : blocks) {
            if (b.id == currId) {
                for (const auto& edge : b.outgoingEdges) {
                    if (reachableFromA.find(edge.targetBlockId) == reachableFromA.end()) {
                        reachableFromA.insert(edge.targetBlockId);
                        q.push(edge.targetBlockId);
                    }
                }
                break;
            }
        }
    }

    // Step 2: Traverse from branchB until we hit a block that exists in reachableFromA
    std::set<int> visitedB;
    std::queue<int> qB;

    qB.push(branchB);
    visitedB.insert(branchB);

    // Immediate check: If branchB is reachable from A (e.g. if(cond) { A } else { empty }), 
    // or if branchB points directly to a node in A's path.
    if (reachableFromA.count(branchB)) return branchB;
    if (reachableFromA.count(branchA)) return branchA;

    while (!qB.empty())
    {
        int currId = qB.front();
        qB.pop();

        // Check if this block is a merge point
        if (reachableFromA.count(currId)) {
            return currId;
        }

        for (const auto& b : blocks) {
            if (b.id == currId) {
                for (const auto& edge : b.outgoingEdges) {
                    if (visitedB.find(edge.targetBlockId) == visitedB.end()) {
                        visitedB.insert(edge.targetBlockId);
                        qB.push(edge.targetBlockId);
                    }
                }
                break;
            }
        }
    }

    return -1; // No merge point found (e.g., returns or throws)
}

/* * Detects If-Else and Switch structures based on the number of outgoing edges.
 * Should be called AFTER findLoops().
 */
 /* * Detects If-Else and Switch structures based on Instruction OpCode AND outgoing edges.
  * This function should be called AFTER findLoops().
  */
void ControlFlowAnalyzer::findConditionals()
{
    for (const auto& block : blocks)
    {
        BlockAnalysisInfo& bi = info[block.id];

        // 1. Skip Loop Headers or empty blocks
        if (!bi.loopChildren.empty()) continue;
        if (block.instructions.empty()) continue;

        const auto& lastInst = block.instructions.back();
        std::string opName = lastInst.opCodeName;

        // --- SWITCH CASE DETECTION ---
        if (opName == "switch")
        {
            bi.type = BlockType::Switch;
            std::cout << "SWITCH Detected at Block " << block.id << std::endl;

            for (const auto& edge : block.outgoingEdges) {
                bi.switchCases.push_back(edge.targetBlockId);
            }

            // Switch logic is complex; avoid automatic merge detection for now
            bi.followNodeId = -1;
        }

        // --- IF / GUARD CLAUSE DETECTION ---
        else if (block.outgoingEdges.size() == 2)
        {
            bi.type = BlockType::If;

            int targetA = block.outgoingEdges[0].targetBlockId;
            int targetB = block.outgoingEdges[1].targetBlockId;

            // Check if one of the branches is "terminal" (e.g., if (error) return;)
            std::set<int> visitedA, visitedB;
            bool isTerminalA = isTerminalBlock(targetA, visitedA);
            bool isTerminalB = isTerminalBlock(targetB, visitedB);

            if (isTerminalA || isTerminalB)
            {
                // This is a Guard Clause, not a standard IF.
                // No merge point exists because one path exits the function.
                bi.followNodeId = -1;

                std::cout << "GUARD IF Detected at Block " << block.id
                    << " (One path terminates). No Merge." << std::endl;
            }
            else
            {
                // This is a standard IF where both paths eventually merge
                int mergeNode = findMergePoint(targetA, targetB);
                bi.followNodeId = mergeNode;

                std::cout << "IF Detected at Block " << block.id
                    << " Merges at: " << mergeNode << std::endl;
            }
        }
    }
}

/*
* Helper function to determine if a block is "terminal" (ends execution).
* Checks if the block ends with return/throw or leads unconditionally to such a block.
*/
bool ControlFlowAnalyzer::isTerminalBlock(int blockId, std::set<int>& visited)
{
    // Prevent infinite recursion in loops
    if (visited.count(blockId)) return false;
    visited.insert(blockId);

    if (blockId < 0 || blockId >= (int)blocks.size()) return false;

    const auto& block = blocks[blockId];
    if (block.instructions.empty()) return false;

    // Check if the last instruction is a return or throw
    std::string op = block.instructions.back().opCodeName;
    if (op == "ret" || op == "throw" || op == "rethrow") {
        return true;
    }

    // If the block flows unconditionally to another block (e.g., br -> ret), check the next one
    if (block.outgoingEdges.size() == 1) {
        return isTerminalBlock(block.outgoingEdges[0].targetBlockId, visited);
    }

    return false;
}