#pragma once
#include <string>
#include <vector>
#include <memory>
#include <sstream>
#include <map>

// --- Helper Functions ---

inline std::string GetIndent(int level) {
    return std::string(level * 4, ' ');
}

// THE FIX: Centralized cleaning function
inline std::string CleanSystemPrefix(std::string text) {
    static const std::vector<std::pair<std::string, std::string>> replacements = {
        { "System.Console.", "Console." },
        { "System.String.",  "string."  },
        { "System.Int32.",   "int."     },
        { "System.Int64.",   "long."    },
        { "System.Double.",  "double."  },
        { "System.Boolean.", "bool."    },
        { "System.Object.",  "object."  },
        { "System.Math.",    "Math."    },
        { "System.Int32",    "int"      }, // Added without dot for type declarations
        { "System.String",   "string"   },
        { "progWithClasses.Point", "Point" },
        { "progWithClasses.", "" }
    };

    for (const auto& p : replacements) {
        size_t pos = 0;
        while ((pos = text.find(p.first, pos)) != std::string::npos) {
            text.replace(pos, p.first.size(), p.second);
            pos += p.second.size();
        }
    }
    return text;
}

// Converts string.Concat(a, b, c) to (a + b + c) for readability
inline std::string ConvertConcatToPlus(const std::string& expr) {
    std::string s = expr;
    for (const std::string& prefix : { std::string("string.Concat("), std::string("System.String.Concat(") }) {
        size_t pos = s.find(prefix);
        while (pos != std::string::npos) {
            size_t start = pos;
            size_t innerStart = pos + prefix.size();
            int depth = 1;
            size_t i = innerStart;
            while (i < s.size() && depth > 0) {
                if (s[i] == '(') depth++;
                else if (s[i] == ')') depth--;
                i++;
            }
            if (depth != 0) break;
            std::string inner = s.substr(innerStart, i - 1 - innerStart);
            std::vector<std::string> args;
            size_t argStart = 0;
            depth = 0;
            for (size_t j = 0; j <= inner.size(); j++) {
                if (j == inner.size() || (depth == 0 && inner[j] == ',')) {
                    std::string arg = inner.substr(argStart, j - argStart);
                    while (!arg.empty() && arg.front() == ' ') arg.erase(0, 1);
                    while (!arg.empty() && arg.back() == ' ') arg.pop_back();
                    if (!arg.empty()) args.push_back(arg);
                    argStart = j + 1;
                } else if (inner[j] == '(') depth++;
                else if (inner[j] == ')') depth--;
            }
            if (args.size() >= 2) {
                std::string result = "(" + args[0];
                for (size_t k = 1; k < args.size(); k++)
                    result += " + " + args[k];
                result += ")";
                s.replace(start, i - start, result);
                pos = start + result.size();
            }
            pos = s.find(prefix, pos);
        }
    }
    return s;
}

// --- AST Nodes ---

class ASTNode {
public:
    virtual ~ASTNode() = default;
    virtual std::string ToCSharp(int indentLevel = 0) const = 0;
};

class BlockNode : public ASTNode {
public:
    std::vector<std::shared_ptr<ASTNode>> statements;

    void AddStatement(std::shared_ptr<ASTNode> stmt) {
        statements.push_back(stmt);
    }

    std::string ToCSharp(int indentLevel = 0) const override {
        std::stringstream ss;
        ss << GetIndent(indentLevel) << "{\n";
        for (const auto& stmt : statements) {
            ss << stmt->ToCSharp(indentLevel + 1) << "\n";
        }
        ss << GetIndent(indentLevel) << "}";
        return ss.str();
    }
};

class AssignmentNode : public ASTNode {
public:
    std::string target;
    std::string expression;

    AssignmentNode(std::string t, std::string e) : target(t), expression(e) {}

    std::string ToCSharp(int indentLevel = 0) const override {
        std::string expr = CleanSystemPrefix(expression);
        expr = ConvertConcatToPlus(expr);
        return GetIndent(indentLevel) + CleanSystemPrefix(target) + " = " + expr + ";";
    }
};

class VariableDeclarationNode : public ASTNode {
public:
    std::string typeName;
    std::string varName;
    std::string initializer;

    VariableDeclarationNode(std::string type, std::string name, std::string init)
        : typeName(type), varName(name), initializer(init) {}

    std::string ToCSharp(int indentLevel = 0) const override {
        std::string init = CleanSystemPrefix(initializer);
        init = ConvertConcatToPlus(init);
        return GetIndent(indentLevel) + CleanSystemPrefix(typeName) + " " + CleanSystemPrefix(varName)
            + " = " + init + ";";
    }
};

class CallStatementNode : public ASTNode {
public:
    std::string callExpression;

    CallStatementNode(std::string expr) : callExpression(expr) {}

    std::string ToCSharp(int indentLevel = 0) const override {
        std::string expr = CleanSystemPrefix(callExpression);
        expr = ConvertConcatToPlus(expr);
        return GetIndent(indentLevel) + expr + ";";
    }
};

class ReturnNode : public ASTNode {
public:
    std::string expression;

    ReturnNode(std::string expr = "") : expression(expr) {}

    std::string ToCSharp(int indentLevel = 0) const override {
        if (expression.empty()) return GetIndent(indentLevel) + "return;";
        std::string expr = CleanSystemPrefix(expression);
        expr = ConvertConcatToPlus(expr);
        return GetIndent(indentLevel) + "return " + expr + ";";
    }
};

class IfNode : public ASTNode {
public:
    std::string condition;
    std::shared_ptr<BlockNode> trueBlock;
    std::shared_ptr<BlockNode> falseBlock;

    IfNode(std::string cond) : condition(cond) {
        trueBlock = std::make_shared<BlockNode>();
    }

    std::string ToCSharp(int indentLevel = 0) const override {
        std::stringstream ss;
        ss << GetIndent(indentLevel) << "if (" << CleanSystemPrefix(condition) << ")\n";
        ss << trueBlock->ToCSharp(indentLevel);

        if (falseBlock && !falseBlock->statements.empty()) {
            ss << "\n" << GetIndent(indentLevel) << "else\n";
            ss << falseBlock->ToCSharp(indentLevel);
        }
        return ss.str();
    }
};

class WhileNode : public ASTNode {
public:
    std::string condition;
    std::shared_ptr<BlockNode> body;

    WhileNode(std::string cond) : condition(cond) {
        body = std::make_shared<BlockNode>();
    }

    std::string ToCSharp(int indentLevel = 0) const override {
        std::stringstream ss;
        ss << GetIndent(indentLevel) << "while (" << CleanSystemPrefix(condition) << ")\n";
        ss << body->ToCSharp(indentLevel);
        return ss.str();
    }
};

class ForNode : public ASTNode {
public:
    std::string init;
    std::string condition;
    std::string increment;
    std::shared_ptr<BlockNode> body;

    ForNode(std::string i, std::string c, std::string inc)
        : init(i), condition(c), increment(inc) {
        body = std::make_shared<BlockNode>();
    }

    std::string ToCSharp(int indentLevel = 0) const override {
        std::stringstream ss;

        // Apply cleaning to init, condition and increment
        std::string c_init = CleanSystemPrefix(init);
        std::string c_cond = CleanSystemPrefix(condition);
        std::string c_inc = CleanSystemPrefix(increment);

        // Simplify increment logic
        size_t eq = c_inc.find(" = ");
        if (eq != std::string::npos) {
            std::string var = c_inc.substr(0, eq);
            std::string rhs = c_inc.substr(eq + 3);
            if (rhs == "(" + var + " + 1)") c_inc = var + "++";
            else if (rhs == "(" + var + " - 1)") c_inc = var + "--";
        }

        ss << GetIndent(indentLevel) << "for (" << c_init << "; "
            << c_cond << "; " << c_inc << ")\n";
        ss << body->ToCSharp(indentLevel);
        return ss.str();
    }
};

class SwitchCaseNode : public ASTNode {

public:

    std::vector<int> values;      // case values (multiple for fallthrough)

    bool isDefault = false;

    std::shared_ptr<BlockNode> body;



    SwitchCaseNode(std::vector<int> vals, bool def = false)

        : values(vals), isDefault(def) {

        body = std::make_shared<BlockNode>();

    }



    std::string ToCSharp(int indentLevel = 0) const override {

        std::stringstream ss;

        if (isDefault) {

            ss << GetIndent(indentLevel) << "default:\n";

        }

        else {

            for (int v : values) {

                ss << GetIndent(indentLevel) << "case " << v << ":\n";

            }

        }

        for (const auto& stmt : body->statements) {

            ss << stmt->ToCSharp(indentLevel + 1) << "\n";

        }

        ss << GetIndent(indentLevel + 1) << "break;";

        return ss.str();

    }

};

class SwitchNode : public ASTNode {
public:
    std::string expression;
    std::vector<std::shared_ptr<SwitchCaseNode>> cases;

    SwitchNode(std::string expr) : expression(expr) {}

    std::string ToCSharp(int indentLevel = 0) const override {
        std::stringstream ss;
        ss << GetIndent(indentLevel) << "switch (" << CleanSystemPrefix(expression) << ")\n";
        ss << GetIndent(indentLevel) << "{\n";
        for (const auto& c : cases) {
            ss << c->ToCSharp(indentLevel + 1) << "\n";
        }
        ss << GetIndent(indentLevel) << "}";
        return ss.str();
    }
};