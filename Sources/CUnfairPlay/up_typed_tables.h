// Generated from the upstream Go recovery tables. Do not edit by hand.
// Every literal here is a public algorithm constant, not enrollment material.
#ifndef UP_TYPED_TABLES_H
#define UP_TYPED_TABLES_H

#include <stdint.h>

typedef struct { uint32_t mask; uint64_t product; } up_front_term;
typedef struct { uint32_t mask; uint8_t product; } up_bool_term;
typedef struct { uint32_t mask; uint32_t product; } up_hook_term;

extern const uint32_t currentOuterInitialTable[167];
extern const uint32_t currentOuterInitialWords[5];
extern const uint32_t outerTableLaneOffsets[21];
extern const up_front_term outerFrontWord0Terms[37];
extern const up_front_term outerFrontWord1Terms[66];
extern const up_front_term outerFrontWord2CoreTerms[22];
extern const up_front_term outerFrontWord2ExtraTerms[12];
extern const up_front_term outerFrontWord3Terms[41];
extern const up_front_term outerFrontWord4Terms[20];
extern const up_front_term outerPreRoundStep1Terms[31];
extern const up_front_term outerPreRoundStep3Terms[15];
extern const up_front_term outerPreRoundStep5Terms[19];
extern const up_front_term outerPreRoundStep13Terms[17];
extern const up_front_term outerPreRoundStep16Terms[39];
extern const up_front_term outerPreRoundStep18Terms[12];
extern const up_front_term outerPreRoundStep20Terms[113];
extern const up_front_term outerPreRoundStep21Terms[15];
extern const up_front_term outerPreRoundStep22Terms[16];
extern const up_front_term outerPreRoundStep28Terms[17];
extern const up_front_term outerPreRoundStep32Terms[13];
extern const up_front_term outerPreRoundStep35Terms[15];
extern const up_front_term outerPreRoundStep36Terms[15];
extern const up_front_term outerPreRoundStep38Terms[15];
extern const up_bool_term outerTableLane0Terms[50];
extern const up_bool_term outerTableLane1Terms[15];
extern const up_bool_term outerTableLane5Terms[7];
extern const up_bool_term outerTableLane6Terms[8];
extern const up_bool_term outerTableLane9Terms[6];
extern const up_bool_term outerTableLane11Terms[13];
extern const up_bool_term outerTableLane12Terms[15];
extern const up_bool_term outerTableLane13Terms[8];
extern const up_bool_term outerTableLane14Terms[14];
extern const up_bool_term outerTableLane20Terms[12];
extern const up_hook_term outerHookOddTerms[21];
extern const uint32_t outerFrontSourceExtras[12][3];
extern const uint8_t selectionSIDBInputMask[16];
extern const uint8_t selectionSIDBOutputMask[16];
extern const uint8_t selectionSIDBChainMask[16];
extern const uint8_t selectionStateAESKey[16];
extern const uint8_t selectionStateIV[16];
extern const uint8_t selectionSIDBAESKey[16];
extern const uint8_t selectionSIDBInputWhitening[16];
extern const uint8_t currentClassRecordMask[16];
extern const uint8_t currentSINFMaterialMask[16];
extern const uint8_t accountClassDigestPrefix[17];
extern const uint8_t accountClassDigestSuffix[12];
extern const uint8_t accountClassAESKey[16];
extern const uint8_t classWorkspaceValueColumn[8];
extern const uint8_t classWorkspaceValueOffset[8];
extern const uint8_t constructorSubstitution[256];
extern const uint8_t constructorAESKey[16];
extern const uint8_t constructorIV[16];
extern const uint8_t typedEnrollmentAlgorithmIdentity[32];
extern const char *const semanticTags[44];

#endif /* UP_TYPED_TABLES_H */
