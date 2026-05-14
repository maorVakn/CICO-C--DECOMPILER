#include "DecompilerSession.h"

DecompilerResult DecompilerSession::process(const std::vector<char>& buffer)
{
    DecompilerResult result;
    std::stringstream codeOutput;
    std::stringstream cfgOutput;

    DotNetLoader loader;

    // check .NET header
    CliHeaderInfo info = loader.checkDotNetHeader(buffer);
    if (!info.isDotNet())
    {
        result.status_code = 210; // not .NET
        return result;
    }

    // load metadata logic
    PEOffsets offsets = DotNetLoader::getPEOffsets(buffer);
    loader.readSections(buffer, offsets);
    uint32_t cliOffset = loader.rvaToFileOffset(info.getRVA());
    if (cliOffset == 0)
    {
        result.status_code = 500;
        return result;
    }

    CLIHeader cliHeader = loader.readCLIHeader(buffer, cliOffset);
    uint32_t metadataOffset = loader.rvaToFileOffset(cliHeader.metadataRVA);

    MetadataHeaderInfo metadataHeader = loader.readMetadataHeader(buffer, metadataOffset);
    MetadataTableInfo tablesStream{ 0 };
    loader.analyzeTablesStream(metadataHeader, metadataOffset, buffer, tablesStream);

    StringsStream stringsStream{};
    loader.readStreamData(stringsStream, metadataHeader, metadataOffset, buffer, "#Strings");

    UsStream usStream{};
    loader.readStreamData(usStream, metadataHeader, metadataOffset, buffer, "#US");

    GuidStream guidStream{};
    loader.readStreamData(guidStream, metadataHeader, metadataOffset, buffer, "#GUID");
    loader.printGuidStream(guidStream);

    BlobStream blobStream{};
    loader.readStreamData(blobStream, metadataHeader, metadataOffset, buffer, "#Blob");
    loader.parseBlobStream(blobStream);

    loader.parseAllMetadataTables(buffer, tablesStream, stringsStream, blobStream, guidStream);
    loader.setMetadataHeaps(stringsStream, blobStream);

    // disassembly and analysis
    Disassembler dis;
    std::map<uint32_t, std::vector<DecodedInstruction>> allMethodsInstructions;
    std::map<uint32_t, MethodBody> allMethodBodies;

    for (const auto& m : loader._methodDefs) {
        if (m.rva == 0) continue;
        MethodBody body = dis.readMethodBody(loader, buffer, m.rva);
        if (body.isValid) {
            allMethodBodies[m.rva] = body;
            std::vector<DecodedInstruction> instructions = dis.disassemble(body, loader, usStream);
            allMethodsInstructions[m.rva] = instructions;
        }
    }

    // CFG and AST generation
    TypeAnalysis typeAnalyzer;
    int count = 1;

    std::set<std::string> allNamespaces = loader.getAllRequiredNamespaces();

    codeOutput << "// Decompiled with CICO .NET Decompiler\n";
    codeOutput << "using System;\n";
    for (const auto& ns : allNamespaces) {
        codeOutput << "using " << ns << ";\n";
    }
    codeOutput << "\n\n";

    // Group methods by namespace and class
    std::map<std::string, std::map<std::string, std::vector<uint32_t>>> namespaceClassMethodIndices;

    // Organize methods by their namespace and class
    for (const auto& typeDef : loader._typeDefs) {
        std::string namespaceName = typeDef.nameSpace;
        std::string className = typeDef.name;

        // Skip <Module> type
        if (className == "<Module>" || className.empty()) continue;

        // Find methods belonging to this type
        uint32_t startMethod = typeDef.methodList;
        uint32_t endMethod;

        // Find the end of this type's method range
        size_t typeIndex = &typeDef - &loader._typeDefs[0];
        if (typeIndex + 1 < loader._typeDefs.size()) {
            endMethod = loader._typeDefs[typeIndex + 1].methodList;
        }
        else {
            endMethod = (uint32_t)loader._methodDefs.size() + 1;
        }

        // Add method indices to the namespace/class grouping
        for (uint32_t i = startMethod - 1; i < endMethod - 1 && i < loader._methodDefs.size(); ++i) {
            namespaceClassMethodIndices[namespaceName][className].push_back(i);
        }
    }

    // Generate code organized by namespace and class

    for (const auto& ns : namespaceClassMethodIndices) {
        if (!ns.first.empty()) {
            codeOutput << "namespace " << ns.first << " {\n";
        }

        for (const auto& cls : ns.second) {
            codeOutput << "    public class " << cls.first << " {\n";

            const TypeDefEntry* matchingTypeDef = nullptr;
            for (const auto& typeDef : loader._typeDefs) {
                if (typeDef.name == cls.first && typeDef.nameSpace == ns.first) {
                    matchingTypeDef = &typeDef;
                    break;
                }
            }

            if (matchingTypeDef) {
                uint32_t startField = matchingTypeDef->fieldList;
                uint32_t endField = (matchingTypeDef - &loader._typeDefs[0] + 1 < loader._typeDefs.size())
                    ? loader._typeDefs[matchingTypeDef - &loader._typeDefs[0] + 1].fieldList
                    : (uint32_t)loader._fieldDefs.size() + 1;

                for (uint32_t i = startField - 1; i < endField - 1 && i < loader._fieldDefs.size(); ++i) {
                    auto& field = loader._fieldDefs[i];
                    std::string access = (field.flags & 0x0006) ? "public " : "private ";
                    std::string fieldType = "var";

                    // Get field signature and determine type
                    BlobEntry& fieldSig = loader.GetFieldSignature(field);
                    if (!fieldSig.value.empty() && fieldSig.value.size() >= 1) {
                        uint8_t firstByte = fieldSig.value[0];
                        uint8_t typeByte = firstByte;

                        // If first byte is FIELD signature (0x06), take second byte as type
                        if (firstByte == 0x06 && fieldSig.value.size() >= 2) {
                            typeByte = fieldSig.value[1];
                        }

                        switch (typeByte) {
                        case 0x01: fieldType = "void"; break;
                        case 0x02: fieldType = "bool"; break;
                        case 0x03: fieldType = "char"; break;
                        case 0x04: fieldType = "sbyte"; break;   // I1
                        case 0x05: fieldType = "byte"; break;    // U1
                        case 0x06: fieldType = "short"; break;   // I2
                        case 0x07: fieldType = "ushort"; break;  // U2
                        case 0x08: fieldType = "int"; break;     // I4
                        case 0x09: fieldType = "uint"; break;    // U4
                        case 0x0A: fieldType = "long"; break;    // I8
                        case 0x0B: fieldType = "ulong"; break;   // U8
                        case 0x0C: fieldType = "float"; break;   // R4 
                        case 0x0D: fieldType = "double"; break;  // R8 
                        case 0x0E: fieldType = "string"; break;  // String 
                        case 0x11: fieldType = "valuetype"; break; // ValueType
                        case 0x12: fieldType = "class"; break;     // Class
                        case 0x1C: fieldType = "object"; break;    // Object
                        default:   fieldType = "var"; break;
                        }
                    }

                    codeOutput << "        " << access << fieldType << " " << field.name << ";\n";
                }

                codeOutput << "\n";

                for (uint32_t methodIndex : cls.second) {
                    const auto& m = loader._methodDefs[methodIndex];
                    auto it = allMethodsInstructions.find(m.rva);
                    if (it != allMethodsInstructions.end()) {
                        ControlFlowGraph cfg(it->second);
                        cfgOutput << cfg.ExportToDot() << "\n";

                        std::vector<std::string> localTypes;
                        auto bodyIt = allMethodBodies.find(m.rva);
                        if (bodyIt != allMethodBodies.end())
                            localTypes = loader.GetLocalVarTypes(bodyIt->second.localVarSigToken);

                        std::vector<std::string> fullData = typeAnalyzer.buildMethodSignature(m, loader, count);
                        auto methodAST = typeAnalyzer.analyzeMethodToAST(it->second, loader, fullData[1], localTypes);

                        codeOutput << "        " << fullData[0] << "\n" << methodAST->ToCSharp(2) << "\n\n";
                    }
                    count++;
                }
            }

            codeOutput << "    }\n";
        }

        if (!ns.first.empty()) {
            codeOutput << "}\n";
        }
    }


    result.code = codeOutput.str();
    result.cfg = cfgOutput.str();
    return result;
}
