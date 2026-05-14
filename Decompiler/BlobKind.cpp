#include "BlobKind.h"


/*
* Convert BlobKind enum to string for easier debugging and logging.
* @param k The BlobKind enum value.
* @return A string representation of the BlobKind.
*/
inline std::string blobKindToString(BlobKind k)
{
    switch (k)
    {
    case BlobKind::Unknown: return "Unknown";
    case BlobKind::MethodSignature: return "MethodSignature";
    case BlobKind::FieldSignature: return "FieldSignature";
    case BlobKind::LocalVarSignature: return "LocalVarSignature";
    case BlobKind::PropertySignature: return "PropertySignature";
    case BlobKind::StandAloneMethodSig: return "StandAloneMethodSig";
    case BlobKind::TypeSpecSignature: return "TypeSpecSignature";
    case BlobKind::CustomAttribute: return "CustomAttribute";
    case BlobKind::MarshalDescriptor: return "MarshalDescriptor";
    case BlobKind::PermissionSet: return "PermissionSet";
    case BlobKind::ConstantBoolean: return "ConstBool";
    case BlobKind::ConstantChar: return "ConstChar";
    case BlobKind::ConstantI4: return "ConstI4";
    case BlobKind::ConstantI8: return "ConstI8";
    case BlobKind::ConstantR4: return "ConstR4";
    case BlobKind::ConstantR8: return "ConstR8";
    case BlobKind::ConstantString: return "ConstString";
    case BlobKind::ConstantNull: return "ConstNull";
    case BlobKind::GenericParamConstraint: return "GenericParamConstraint";
    case BlobKind::MethodSpec: return "MethodSpec";
    }
    return "Unknown";
}


inline std::string ElementTypeToString(ElementType t)
{
    switch (t)
    {
    case ElementType::END:          return "END";
    case ElementType::VOID:         return "VOID";
    case ElementType::BOOLEAN:      return "BOOLEAN";
    case ElementType::CHAR:         return "CHAR";
    case ElementType::I1:           return "I1";
    case ElementType::U1:           return "U1";
    case ElementType::I2:           return "I2";
    case ElementType::U2:           return "U2";
    case ElementType::I4:           return "I4";
    case ElementType::U4:           return "U4";
    case ElementType::I8:           return "I8";
    case ElementType::U8:           return "U8";
    case ElementType::R4:           return "R4";
    case ElementType::R8:           return "R8";
    case ElementType::STRING:       return "STRING";

    case ElementType::PTR:          return "PTR";
    case ElementType::BYREF:        return "BYREF";

    case ElementType::VALUETYPE:    return "VALUETYPE";
    case ElementType::CLASS:        return "CLASS";

    case ElementType::VAR:          return "VAR";

    case ElementType::ARRAY:        return "ARRAY";

    case ElementType::GENERICINST:  return "GENERICINST";
    case ElementType::TYPEDBYREF:   return "TYPEDBYREF";

    case ElementType::I:            return "I";
    case ElementType::U:            return "U";

    case ElementType::FNPTR:        return "FNPTR";

    case ElementType::OBJECT:       return "OBJECT";
    case ElementType::SZARRAY:      return "SZARRAY";
    case ElementType::MVAR:         return "MVAR";

    case ElementType::CMOD_REQD:    return "CMOD_REQD";
    case ElementType::CMOD_OPT:     return "CMOD_OPT";

    case ElementType::INTERNAL:     return "INTERNAL";

    case ElementType::MODIFIER:     return "MODIFIER";
    case ElementType::SENTINEL:     return "SENTINEL";
    case ElementType::PINNED:       return "PINNED";

    case ElementType::UNKNOWN:      return "UNKNOWN";

    default:                        return "<INVALID>";
    }
}
