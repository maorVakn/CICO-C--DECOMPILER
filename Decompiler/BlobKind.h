#pragma once
#include <string>
#include <memory>
#include <vector>

// #Blob = compressed binary format - in this file:
// BlobKind = what the blob represents
// ElementType = how types are encoded
// TypeSignature = AST for types
// MethodSignatureInfo = decoded method prototype


/************************************************************************
**BlobKind Enum - if add new kinds, update blobKindToString function too*
*************************************************************************/
enum class ElementType : uint8_t 
{ // from  the ECMA-335 spec - represents type encodings inside signatures
    END = 0x00,
    VOID = 0x01,
    BOOLEAN = 0x02,
    CHAR = 0x03,
    I1 = 0x04,
    U1 = 0x05,
    I2 = 0x06,
    U2 = 0x07,
    I4 = 0x08,
    U4 = 0x09,
    I8 = 0x0A,
    U8 = 0x0B,
    R4 = 0x0C,
    R8 = 0x0D,
    STRING = 0x0E,

    PTR = 0x0F,
    BYREF = 0x10,

    VALUETYPE = 0x11,
    CLASS = 0x12,

    VAR = 0x13,

    ARRAY = 0x14,

    GENERICINST = 0x15,
    TYPEDBYREF = 0x16,

    I = 0x18,
    U = 0x19,

    FNPTR = 0x1B,

    OBJECT = 0x1C,
    SZARRAY = 0x1D,
    MVAR = 0x1E,

    CMOD_REQD = 0x1F,
    CMOD_OPT = 0x20,

    INTERNAL = 0x21,

    MODIFIER = 0x40,
    SENTINEL = 0x41,
    PINNED = 0x45,

    UNKNOWN = 0xFF
};


struct TypeSignature // a recursive tree structure that can represent any .NET type.
{
    ElementType type;

    // For CLASS / VALUETYPE
    uint32_t typeDefOrRef = 0;

    // For PTR / BYREF / SZARRAY / ARRAY element types
    std::unique_ptr<TypeSignature> innerType;

    // For ARRAY
	bool isArray = false;
    uint32_t arrayRank = 0;
    std::vector<uint32_t> arraySizes;
    std::vector<int32_t> arrayLowerBounds;

    // For GENERICINST
    bool isValueTypeGeneric = false;
    uint32_t genericType = 0;
    std::vector<TypeSignature> genericArgs;

    // For VAR / MVAR
    uint32_t number = 0;

};


struct MethodSignatureInfo // represents a fully decoded method signature
{
    uint8_t callingConvention;
    uint8_t paramCount;
    TypeSignature returnType;
    std::vector<TypeSignature> parameterTypes;
};

enum class BlobKind
{
    Unknown = 0,          // Default when type cannot be determined

    // Signatures
    MethodSignature,      // MethodDefSig, MethodRefSig
    FieldSignature,       // FieldSig
    LocalVarSignature,    // LocalVarSig
    PropertySignature,    // PropertySig
    StandAloneMethodSig,  // StandAloneSig (locals + return)
    TypeSpecSignature,    // TypeSpec blob

    // Custom attributes
    CustomAttribute,

    // Marshal information
    MarshalDescriptor,

    // Security
    PermissionSet,

    // Constant values
    ConstantBoolean,
    ConstantChar,
    ConstantI4,
    ConstantI8,
    ConstantR4,
    ConstantR8,
    ConstantString,
    ConstantNull,

    // Other metadata blobs
    GenericParamConstraint,
    MethodSpec
};


