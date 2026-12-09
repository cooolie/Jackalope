/*
Copyright 2021 Google LLC

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

https ://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

#include "arch/x86/x86_assembler.h"

// int3
unsigned char BREAKPOINT[] = {0xCC};

// nop
unsigned char NOP[] = {0x90};

// ret
unsigned char RETURN[] = {0xC3};

// jmp offset
unsigned char JMP[] = {0xe9, 0x00, 0x00, 0x00, 0x00};

// call offset
unsigned char CALL[] = {0xe8, 0x00, 0x00, 0x00, 0x00};

// warning, this is rip-relative on x64 but absolute on 32-bit
// jmp [offset]
unsigned char JMP_MEM[] = {0xFF, 0x25, 0x00, 0x00, 0x00, 0x00};

// lea rsp, [rsp + disp]
unsigned char LEARSP[] = {0x48, 0x8d, 0xa4, 0x24, 0x00, 0x00, 0x00, 0x00};
// lea esp, [esp + disp]
unsigned char LEAESP[] = {0x8D, 0xA4, 0x24, 0x00, 0x00, 0x00, 0x00};

// push flags
// push rax
// push rbx
unsigned char PUSH_FAB[] = {0x9c, 0x50, 0x53};

// push rax
// push rbx
unsigned char PUSH_AB[] = {0x50, 0x53};

// push flags
// push rax
unsigned char PUSH_FA[] = {0x9c, 0x50};

// push flags
unsigned char PUSH_F[] = {0x9c};

// push rax
unsigned char PUSH_A[] = {0x50};

// push rbx
unsigned char PUSH_B[] = {0x53};

// pop rbx
// pop rax
// pop flags
unsigned char POP_BAF[] = {0x5B, 0x58, 0x9d};

// pop rbx
// pop rax
unsigned char POP_BA[] = {0x5B, 0x58};

// pop rax
// pop flags
unsigned char POP_AF[] = {0x58, 0x9d};

// pop rax
unsigned char POP_A[] = {0x58};

// and rbx, constant
unsigned char AND_RBX[] = {0x48, 0x81, 0xe3, 0x00, 0x00, 0x00, 0x00};
// and ebx, constant
unsigned char AND_EBX[] = {0x81, 0xe3, 0x00, 0x00, 0x00, 0x00};

// mov rbx, rax
unsigned char MOV_RBXRAX[] = {0x48, 0x89, 0xC3};
// shr rbx, 1
unsigned char SHR_RBX_1[] = {0x48, 0xD1, 0xEB};
unsigned char HASH_RBX_XOR12_SHL3[] = {
    0x48, 0xC1, 0xEB, 0x0C,  // shr rbx, 12
    0x48, 0x31, 0xC3,        // xor rbx, rax
    0x48, 0xC1, 0xE3, 0x03   // shl rbx, 3
};
unsigned char JNE_NEAR[] = {0x0F, 0x85, 0x00, 0x00, 0x00, 0x00};
// mov ebx, eax
unsigned char MOV_EBXEAX[] = {0x89, 0xC3};

// add rbx, [offset]
unsigned char ADD_RBXRIPRELATIVE[] = {0x48, 0x03, 0x1D, 0x00, 0x00, 0x00, 0x00};
// add ebx, [offset]
unsigned char ADD_EBXRIPRELATIVE[] = {0x03, 0x1D, 0x00, 0x00, 0x00, 0x00};

// jmp [rbx]
unsigned char JMP_B[] = {0xFF, 0x23};

// cmp rax, [offset]
unsigned char CMP_RAX[] = {0x48, 0x3B, 0x05, 0x00, 0x00, 0x00, 0x00};
// cmp eax, [offset]
unsigned char CMP_EAX[] = {0x3B, 0x05, 0x00, 0x00, 0x00, 0x00};

// je offset
unsigned char JE[] = {0x0F, 0x84, 0x00, 0x00, 0x00, 0x00};

// jne offset
unsigned char JNE[] = {0x0F, 0x85, 0x00, 0x00, 0x00, 0x00};

// jmp short rel8
unsigned char JMP_SHORT[] = {0xEB, 0x00};

// jne short rel8
unsigned char JNE_SHORT[] = {0x75, 0x00};

// push qword ptr [rsp]
unsigned char PUSH_RSP_MEM[] = {0xFF, 0x34, 0x24};
// mov rbx, [rsp + 16]
unsigned char MOV_RBX_RSP16[] = {0x48, 0x8B, 0x5C, 0x24, 0x10};
// mov [rsp + 8], rbx
unsigned char MOV_RSP8_RBX[] = {0x48, 0x89, 0x5C, 0x24, 0x08};
// lea rbx, [rip + disp32]
unsigned char LEA_RBX_RIP[] = {0x48, 0x8D, 0x1D, 0x00, 0x00, 0x00, 0x00};
// mov [rsp + 16], rbx
unsigned char MOV_RSP16_RBX[] = {0x48, 0x89, 0x5C, 0x24, 0x10};

// mov [rsp], imm
unsigned char WRITE_SP_IMM[] = {0xC7, 0x04, 0x24, 0xAA, 0xAA, 0xAA, 0xAA};
// mov [rsp+4], imm
unsigned char WRITE_SP_4_IMM[] = {0xC7, 0x44, 0x24, 0x04,
                                  0xAA, 0xAA, 0xAA, 0xAA};

// mov rax, [rsp + offset]
unsigned char MOV_RAX_RSPMEM[] = {0x48, 0x8B, 0x84, 0x24,
                                  0xAA, 0xAA, 0xAA, 0x0A};
// mov eax, [esp + offset]
unsigned char MOV_EAX_ESPMEM[] = {0x8B, 0x84, 0x24, 0xAA, 0xAA, 0xAA, 0x0A};

// mov [rsp + offset], rax
unsigned char MOV_RSPMEM_RAX[] = {0x48, 0x89, 0x84, 0x24,
                                  0xAA, 0xAA, 0xAA, 0x0A};
// mov [esp + offset], eax
unsigned char MOV_ESPMEM_EAX[] = {0x89, 0x84, 0x24, 0xAA, 0xAA, 0xAA, 0x0A};

// mov byte ptr [0], 0
unsigned char CRASH_64[] = {0xC6, 0x04, 0x25, 0x00, 0x00, 0x00, 0x00, 0x00};
unsigned char CRASH_32[] = {0xC6, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00};

// fixes the memory displacement of the current instruction
// (assumes it is in the 4 last bytes)
inline void X86Assembler::FixDisp4(ModuleInfo *module, int32_t disp) {
  *(int32_t *)(module->instrumented_code_local +
               module->instrumented_code_allocated - 4) = disp;
}

void X86Assembler::Crash(ModuleInfo *module) {
  if (tinyinst_.child_ptr_size == 8) {
    tinyinst_.WriteCode(module, CRASH_64, sizeof(CRASH_64));
  } else {
    tinyinst_.WriteCode(module, CRASH_32, sizeof(CRASH_32));
  }
}

size_t X86Assembler::Breakpoint(ModuleInfo *module) {
  size_t ret = tinyinst_.GetCurrentInstrumentedAddress(module);
  tinyinst_.WriteCode(module, &BREAKPOINT, sizeof(BREAKPOINT));
  return ret;
}

void X86Assembler::Nop(ModuleInfo *module) {
  tinyinst_.WriteCode(module, &NOP, sizeof(NOP));
}

void X86Assembler::Ret(ModuleInfo *module) {
  tinyinst_.WriteCode(module, &RETURN, sizeof(RETURN));
}

void X86Assembler::JmpAddress(ModuleInfo *module, size_t address) {
  // just insert a jump to address
  tinyinst_.WriteCode(module, JMP_MEM, sizeof(JMP_MEM));
  if (tinyinst_.child_ptr_size == 4) {
    FixDisp4(module, (int32_t)tinyinst_.GetCurrentInstrumentedAddress(module));
  }
  tinyinst_.WritePointer(module, (size_t)address);
}

// checks if the instruction uses RIP-relative addressing,
// e.g. mov rax, [rip+displacement]; call [rip+displacement]
// and, if so, returns the memory address being referenced
bool X86Assembler::IsRipRelative(ModuleInfo *module,
                                 Instruction& inst,
                                 size_t instruction_address,
                                 size_t *mem_address) {
  bool rip_relative = false;
  int64_t disp;

  uint32_t memops = xed_decoded_inst_number_of_memory_operands(&inst.xedd);

  for (uint32_t i = 0; i < memops; i++) {
    xed_reg_enum_t base = xed_decoded_inst_get_base_reg(&inst.xedd, i);
    switch (base) {
      case XED_REG_RIP:
      case XED_REG_EIP:
      case XED_REG_IP:
        rip_relative = true;
        disp = xed_decoded_inst_get_memory_displacement(&inst.xedd, i);
        break;
      default:
        break;
    }
  }

  if (!rip_relative) return false;

  // some wide NOPS migth appear as having a RIP relative offset
  // treat them as normal instructions
  xed_category_enum_t category = xed_decoded_inst_get_category(&inst.xedd);
  if(category == XED_CATEGORY_WIDENOP) return false;

  size_t instruction_size = xed_decoded_inst_get_length(&inst.xedd);
  *mem_address = (size_t)(instruction_address + instruction_size + disp);

  return rip_relative;
}

// adds/subtracts a given offset to the stack pointer
// this is done using LEA instruction rather than ADD/SUB
// to avoid clobbering the flags
void X86Assembler::OffsetStack(ModuleInfo *module, int32_t offset) {
  // lea rsp, [rsp + offset]
  if (tinyinst_.child_ptr_size == 8) {
    tinyinst_.WriteCode(module, LEARSP, sizeof(LEARSP));
  } else {
    tinyinst_.WriteCode(module, LEAESP, sizeof(LEAESP));
  }

  FixDisp4(module, offset);
}

// mov rax, [rsp + offset]
void X86Assembler::ReadStack(ModuleInfo *module, int32_t offset) {
  if (tinyinst_.child_ptr_size == 8) {
    tinyinst_.WriteCode(module, MOV_RAX_RSPMEM, sizeof(MOV_RAX_RSPMEM));
  } else {
    tinyinst_.WriteCode(module, MOV_EAX_ESPMEM, sizeof(MOV_EAX_ESPMEM));
  }
  FixDisp4(module, offset);
}

// mov [rsp + offset], rax
void X86Assembler::WriteStack(ModuleInfo *module, int32_t offset) {
  if (tinyinst_.child_ptr_size == 8) {
    tinyinst_.WriteCode(module, MOV_RSPMEM_RAX, sizeof(MOV_RSPMEM_RAX));
  } else {
    tinyinst_.WriteCode(module, MOV_ESPMEM_EAX, sizeof(MOV_ESPMEM_EAX));
  }
  FixDisp4(module, offset);
}

// adds another observed original_target -> actual_target pair
// to the golbal jumptable at the appropriate location
void X86Assembler::TranslateJmp(ModuleInfo *module,
                                ModuleInfo *target_module,
                                size_t original_target,
                                size_t actual_target,
                                IndirectBreakpoinInfo& breakpoint_info,
                                bool global_indirect,
                                size_t previous_offset,
                                bool preserve_flags) {

  // cmp RAX, [original_target]
  if (tinyinst_.child_ptr_size == 8) {
    tinyinst_.WriteCode(module, CMP_RAX, sizeof(CMP_RAX));
  } else {
    tinyinst_.WriteCode(module, CMP_EAX, sizeof(CMP_EAX));
  }
  size_t cmp_offset = module->instrumented_code_allocated;

  // jne previous_list_head (fallthrough on hit: 0 taken branches)
  tinyinst_.WriteCode(module, JNE, sizeof(JNE));
  FixDisp4(module, (int32_t)((int64_t)previous_offset -
                             (int64_t)module->instrumented_code_allocated));

  // (maybe) pop RBX
  // pop RAX
  // pop flags
  if (global_indirect) {
    if (preserve_flags) {
      tinyinst_.WriteCode(module, POP_BAF, sizeof(POP_BAF));
    } else {
      tinyinst_.WriteCode(module, POP_BA, sizeof(POP_BA));
    }
  } else {
    tinyinst_.WriteCode(module, POP_AF, sizeof(POP_AF));
  }

  if (tinyinst_.sp_offset) {
    OffsetStack(module, tinyinst_.sp_offset);
  }

  // consider indirect call/jump an edge and insert appropriate instrumentation
  tinyinst_.InstrumentEdge(module, target_module, breakpoint_info.source_bb,
                           original_target);

  bool use_direct_jmp = (target_module == module);
  if (!use_direct_jmp && !target_module && tinyinst_.child_ptr_size == 8) {
    int64_t rel = (int64_t)actual_target -
                  (int64_t)(tinyinst_.GetCurrentInstrumentedAddress(module) + sizeof(JMP));
    if (llabs(rel) <= 0x7FFFFFFF) {
      use_direct_jmp = true;
    }
  }

  if (use_direct_jmp) {
    // Direct relative jump for intra-module or nearby external targets
    tinyinst_.WriteCode(module, JMP, sizeof(JMP));
    FixDisp4(module, (int32_t)((int64_t)actual_target -
                               (int64_t)tinyinst_.GetCurrentInstrumentedAddress(module)));
    if (tinyinst_.child_ptr_size == 8) {
      *(int32_t *)(module->instrumented_code_local + cmp_offset - 4) =
          (int32_t)((int64_t)module->instrumented_code_allocated -
                    (int64_t)cmp_offset);
    } else {
      *(int32_t *)(module->instrumented_code_local + cmp_offset - 4) =
          (int32_t)tinyinst_.GetCurrentInstrumentedAddress(module);
    }
  } else {
    // jmp [actual_target]
    tinyinst_.WriteCode(module, JMP_MEM, sizeof(JMP_MEM));

    if (tinyinst_.child_ptr_size == 8) {
      FixDisp4(module, (int32_t)tinyinst_.child_ptr_size);
      *(int32_t *)(module->instrumented_code_local + cmp_offset - 4) =
      (int32_t)((int64_t)module->instrumented_code_allocated -
                (int64_t)cmp_offset);
    } else {
      FixDisp4(module,
               (int32_t)(tinyinst_.GetCurrentInstrumentedAddress(module) +
               tinyinst_.child_ptr_size));
      *(int32_t *)(module->instrumented_code_local + cmp_offset - 4) =
          (int32_t)tinyinst_.GetCurrentInstrumentedAddress(module);
    }
  }
}

void X86Assembler::InstrumentRet(ModuleInfo *module,
                                 Instruction &inst,
                                 size_t instruction_address,
                                 TinyInst::IndirectInstrumentation mode,
                                 size_t bb_address) {
  // lots of moving around, but the problem is
  // we need to store context in the same place
  // where the return address is

  // at the end, the stack must be
  // saved RAX
  // saved EFLAGS
  // <sp_offset>
  // and RAX must contain return address

  // store rax to a safe offset
  int32_t ax_offset = -tinyinst_.sp_offset - 2 * tinyinst_.child_ptr_size;
  WriteStack(module, ax_offset);
  // copy return address to a safe offset
  int32_t ret_offset = ax_offset - tinyinst_.child_ptr_size;
  ReadStack(module, 0);
  WriteStack(module, ret_offset);
  // get ret immediate
  int32_t imm = (int32_t)xed_decoded_inst_get_unsigned_immediate(&inst.xedd);
  // align the stack
  int32_t ret_pop =
      (int32_t)tinyinst_.child_ptr_size + imm - tinyinst_.sp_offset;
  OffsetStack(module, ret_pop);  // pop
  ax_offset -= ret_pop;
  ret_offset -= ret_pop;
  // write data to stack
  tinyinst_.WriteCode(module, PUSH_F, sizeof(PUSH_F));
  ax_offset += tinyinst_.child_ptr_size;
  ret_offset += tinyinst_.child_ptr_size;
  ReadStack(module, ax_offset);
  tinyinst_.WriteCode(module, PUSH_A, sizeof(PUSH_A));
  ax_offset += tinyinst_.child_ptr_size;
  ret_offset += tinyinst_.child_ptr_size;
  ReadStack(module, ret_offset);
  tinyinst_.InstrumentIndirect(module,
                               inst,
                               instruction_address,
                               mode,
                               bb_address);
}

// converts an indirect jump/call into a MOV instruction
// which moves the target of the indirect call into the RAX/EAX register
// and writes this instruction into the code buffer
void X86Assembler::MovIndirectTarget(ModuleInfo *module,
                                     Instruction &inst,
                                     size_t original_address,
                                     int32_t stack_offset) {
  size_t mem_address = 0;
  bool rip_relative =
      IsRipRelative(module, inst, original_address, &mem_address);

  xed_error_enum_t xed_error;
  uint32_t olen;

  const xed_inst_t *xi = xed_decoded_inst_inst(&inst.xedd);
  const xed_operand_t *op = xed_inst_operand(xi, 0);
  xed_operand_enum_t operand_name = xed_operand_name(op);

  xed_state_t dstate;
  dstate.mmode = (xed_machine_mode_enum_t)tinyinst_.child_ptr_size == 8
                     ? XED_MACHINE_MODE_LONG_64
                     : XED_MACHINE_MODE_LEGACY_32;
  dstate.stack_addr_width = (xed_address_width_enum_t)tinyinst_.child_ptr_size;

  xed_reg_enum_t dest_reg;
  if (tinyinst_.child_ptr_size == 4) {
    dest_reg = XED_REG_EAX;
  } else {
    dest_reg = XED_REG_RAX;
  }

  xed_encoder_request_t mov;
  xed_encoder_request_zero_set_mode(&mov, &dstate);
  xed_encoder_request_set_iclass(&mov, XED_ICLASS_MOV);

  xed_encoder_request_set_effective_operand_width(
      &mov, (uint32_t)(tinyinst_.child_ptr_size * 8));
  xed_encoder_request_set_effective_address_size(
      &mov, (uint32_t)(tinyinst_.child_ptr_size * 8));

  xed_encoder_request_set_reg(&mov, XED_OPERAND_REG0, dest_reg);
  xed_encoder_request_set_operand_order(&mov, 0, XED_OPERAND_REG0);

  if (operand_name == XED_OPERAND_MEM0) {
    xed_encoder_request_set_mem0(&mov);
    xed_reg_enum_t base_reg = xed_decoded_inst_get_base_reg(&inst.xedd, 0);
    xed_encoder_request_set_base0(&mov, base_reg);
    xed_encoder_request_set_seg0(&mov, xed_decoded_inst_get_seg_reg(&inst.xedd, 0));
    xed_encoder_request_set_index(&mov,
                                  xed_decoded_inst_get_index_reg(&inst.xedd, 0));
    xed_encoder_request_set_scale(&mov, xed_decoded_inst_get_scale(&inst.xedd, 0));
    // in an unlikely case where base is rsp, disp needs fixing
    // this is because we pushed stuff on the stack
    if ((base_reg == XED_REG_SP) || (base_reg == XED_REG_ESP) ||
        (base_reg == XED_REG_RSP)) {
      // printf("base = sp\n");
      int64_t disp =
          xed_decoded_inst_get_memory_displacement(&inst.xedd, 0) + stack_offset;
      // always use disp width 4 in this case
      xed_encoder_request_set_memory_displacement(&mov, disp, 4);
    } else {
      xed_encoder_request_set_memory_displacement(
          &mov, xed_decoded_inst_get_memory_displacement(&inst.xedd, 0),
          xed_decoded_inst_get_memory_displacement_width(&inst.xedd, 0));
    }
    xed_encoder_request_set_memory_operand_length(
        &mov, xed_decoded_inst_get_memory_operand_length(&inst.xedd, 0));
    xed_encoder_request_set_operand_order(&mov, 1, XED_OPERAND_MEM0);
  } else if (operand_name == XED_OPERAND_REG0) {
    xed_encoder_request_set_reg(
        &mov,
        XED_OPERAND_REG1,
        xed_decoded_inst_get_reg(&inst.xedd, XED_OPERAND_REG0));
    xed_encoder_request_set_operand_order(&mov, 1, XED_OPERAND_REG1);
  } else {
    FATAL("Unexpected operand in indirect jump/call");
  }

  unsigned char encoded[15];
  xed_error = xed_encode(&mov, encoded, sizeof(encoded), &olen);
  if (xed_error != XED_ERROR_NONE) {
    FATAL("Error encoding instruction");
  }

  if (rip_relative) {
    // fix displacement
    size_t out_instruction_size = olen;
    int64_t fixed_disp =
        (int64_t)mem_address -
        (int64_t)((size_t)module->instrumented_code_remote +
                  module->instrumented_code_allocated +
                  out_instruction_size);
    xed_encoder_request_set_memory_displacement(&mov, fixed_disp, 4);
    xed_error = xed_encode(&mov, encoded, sizeof(encoded), &olen);
    if (xed_error != XED_ERROR_NONE) {
      FATAL("Error encoding instruction");
    }
    if (olen != out_instruction_size) {
      FATAL("Unexpected instruction size");
    }
  }

  tinyinst_.WriteCode(module, encoded, olen);
}

// Emits a shared per-module global jumptable hash + lookup dispatch stub
void X86Assembler::EmitGlobalJumptableDispatch(ModuleInfo *module,
                                               size_t jumptable_address_offset,
                                               size_t *dispatch_offset_out) {
  if (tinyinst_.child_ptr_size != 8) return;
  *dispatch_offset_out = module->instrumented_code_allocated;
  tinyinst_.WriteCode(module, MOV_RBXRAX, sizeof(MOV_RBXRAX));
  tinyinst_.WriteCode(module, HASH_RBX_XOR12_SHL3, sizeof(HASH_RBX_XOR12_SHL3));
  tinyinst_.WriteCode(module, AND_RBX, sizeof(AND_RBX));
  FixDisp4(module, (int32_t)((JUMPTABLE_SIZE - 1) * tinyinst_.child_ptr_size));
  tinyinst_.WriteCode(module, ADD_RBXRIPRELATIVE, sizeof(ADD_RBXRIPRELATIVE));
  FixDisp4(module, (int32_t)((int64_t)jumptable_address_offset -
                             (int64_t)module->instrumented_code_allocated));
  tinyinst_.WriteCode(module, JMP_B, sizeof(JMP_B));
}

// translates indirect jump or call
// using global jumptable
void X86Assembler::InstrumentGlobalIndirect(ModuleInfo *module,
                                            Instruction &inst,
                                            size_t instruction_address) {
  xed_category_enum_t cat = xed_decoded_inst_get_category(&inst.xedd);
  bool use_icall_fast = (tinyinst_.child_ptr_size == 8 &&
                         cat == XED_CATEGORY_CALL &&
                         module->jumptable_icall_address_offset != 0);
  bool use_inline_cache = (tinyinst_.child_ptr_size == 8 &&
                           cat != XED_CATEGORY_RET &&
                           !tinyinst_.HasEdgeInstrumentation());

  if (use_inline_cache) {
    if (tinyinst_.sp_offset) {
      OffsetStack(module, -tinyinst_.sp_offset);
    }

    int32_t stack_offset;
    if (use_icall_fast) {
      tinyinst_.WriteCode(module, PUSH_A, sizeof(PUSH_A));
      stack_offset = tinyinst_.sp_offset + tinyinst_.child_ptr_size;
    } else {
      tinyinst_.WriteCode(module, PUSH_FA, sizeof(PUSH_FA));
      stack_offset = tinyinst_.sp_offset + 2 * tinyinst_.child_ptr_size;
    }
    if (cat == XED_CATEGORY_CALL) {
      stack_offset += tinyinst_.child_ptr_size;
    }

    MovIndirectTarget(module, inst, instruction_address, stack_offset);

    // 2-entry polymorphic inline cache
    size_t cmp_end_offset[2];
    size_t jne_end_offset[2];
    size_t ic_hit_offset[2];
    size_t ic_jmp_disp_offset[2];

    for (int slot = 0; slot < 2; slot++) {
      tinyinst_.WriteCode(module, CMP_RAX, sizeof(CMP_RAX));
      cmp_end_offset[slot] = module->instrumented_code_allocated;

      tinyinst_.WriteCode(module, JNE_SHORT, sizeof(JNE_SHORT));
      jne_end_offset[slot] = module->instrumented_code_allocated;

      ic_hit_offset[slot] = module->instrumented_code_allocated;
      if (use_icall_fast) {
        tinyinst_.WriteCode(module, POP_A, sizeof(POP_A));
      } else {
        tinyinst_.WriteCode(module, POP_AF, sizeof(POP_AF));
      }
      if (tinyinst_.sp_offset) {
        OffsetStack(module, tinyinst_.sp_offset);
      }
      tinyinst_.WriteCode(module, JMP, sizeof(JMP));
      ic_jmp_disp_offset[slot] = module->instrumented_code_allocated - 4;

      if (slot == 0) {
        *(int8_t *)(module->instrumented_code_local + jne_end_offset[0] - 1) =
            (int8_t)(module->instrumented_code_allocated - jne_end_offset[0]);
      }
    }

    // Pre-populate slots from previous runs if available
    uint32_t callsite_rva = (uint32_t)(instruction_address - module->min_address);
    uint64_t pre_orig[2] = {0, 0};
    uint8_t pre_count = 0;
    auto known_it = module->known_ic_targets.find(callsite_rva);
    if (known_it != module->known_ic_targets.end()) {
      for (uint8_t i = 0; i < known_it->second.count && pre_count < 2; i++) {
        uint32_t rva = known_it->second.rva[i];
        auto bb_it = module->basic_blocks.find(rva);
        if (bb_it != module->basic_blocks.end()) {
          size_t trans_addr = (size_t)module->instrumented_code_remote + bb_it->second;
          size_t jmp_end_remote = (size_t)module->instrumented_code_remote + ic_jmp_disp_offset[pre_count] + 4;
          int64_t rel = (int64_t)trans_addr - (int64_t)jmp_end_remote;
          if (llabs(rel) <= 0x7FFFFFFF) {
            *(int32_t *)(module->instrumented_code_local + ic_jmp_disp_offset[pre_count]) = (int32_t)rel;
            pre_orig[pre_count] = (uint64_t)(module->min_address + rva);
            pre_count++;
          }
        }
      }
    }

    // ic_miss: 1-byte `push rbx` if both slots pre-populated, else 1-byte int3
    size_t ic_miss_offset = module->instrumented_code_allocated;
    *(int8_t *)(module->instrumented_code_local + jne_end_offset[1] - 1) =
        (int8_t)(ic_miss_offset - jne_end_offset[1]);
    size_t ic_miss_remote = 0;
    if (pre_count == 2) {
      tinyinst_.WriteCode(module, PUSH_B, sizeof(PUSH_B));
    } else {
      ic_miss_remote = Breakpoint(module);
    }

    size_t dispatch_off = use_icall_fast ? module->jt_icall_dispatch_offset
                                         : module->jt_dispatch_offset;
    if (dispatch_off) {
      tinyinst_.WriteCode(module, JMP, sizeof(JMP));
      FixDisp4(module, (int32_t)((int64_t)dispatch_off -
                                 (int64_t)module->instrumented_code_allocated));
    } else {
      tinyinst_.WriteCode(module, MOV_RBXRAX, sizeof(MOV_RBXRAX));
      tinyinst_.WriteCode(module, HASH_RBX_XOR12_SHL3, sizeof(HASH_RBX_XOR12_SHL3));
      tinyinst_.WriteCode(module, AND_RBX, sizeof(AND_RBX));
      FixDisp4(module, (int32_t)((JUMPTABLE_SIZE - 1) * tinyinst_.child_ptr_size));

      size_t jt_addr_off = use_icall_fast ? module->jumptable_icall_address_offset
                                          : module->jumptable_address_offset;
      tinyinst_.WriteCode(module, ADD_RBXRIPRELATIVE, sizeof(ADD_RBXRIPRELATIVE));
      FixDisp4(module, (int32_t)((int64_t)jt_addr_off -
                                 (int64_t)module->instrumented_code_allocated));
      tinyinst_.WriteCode(module, JMP_B, sizeof(JMP_B));
    }

    size_t ic_orig_slot_offset[2];
    for (int slot = 0; slot < 2; slot++) {
      ic_orig_slot_offset[slot] = module->instrumented_code_allocated;
      *(int32_t *)(module->instrumented_code_local + cmp_end_offset[slot] - 4) =
          (int32_t)((int64_t)ic_orig_slot_offset[slot] - (int64_t)cmp_end_offset[slot]);
      tinyinst_.WritePointer(module, (size_t)pre_orig[slot]);
    }

    if (pre_count < 2) {
      InlineCacheInfo ic_info;
      ic_info.ic_miss_offset = ic_miss_offset;
      for (int slot = 0; slot < 2; slot++) {
        ic_info.ic_hit_offset[slot] = ic_hit_offset[slot];
        ic_info.ic_jmp_disp_offset[slot] = ic_jmp_disp_offset[slot];
        ic_info.ic_orig_slot_offset[slot] = ic_orig_slot_offset[slot];
        ic_info.populated_orig[slot] = (size_t)pre_orig[slot];
      }
      ic_info.callsite_rva = callsite_rva;
      ic_info.preserve_flags = !use_icall_fast;
      ic_info.populated_count = pre_count;
      ic_info.max_slots = 2;
      module->br_ic_populate[ic_miss_remote] = ic_info;
    }
    return;
  }

  if (cat != XED_CATEGORY_RET) {
    if (tinyinst_.sp_offset) {
      OffsetStack(module, -tinyinst_.sp_offset);
    }

    int32_t stack_offset;
    if (use_icall_fast) {
      // Windows/SysV x64 ABI: EFLAGS is caller-saved across CALL
      tinyinst_.WriteCode(module, PUSH_AB, sizeof(PUSH_AB));
      stack_offset = tinyinst_.sp_offset + 2 * tinyinst_.child_ptr_size;
    } else {
      // push eflags
      // push RAX
      // push RBX
      tinyinst_.WriteCode(module, PUSH_FAB, sizeof(PUSH_FAB));
      stack_offset = tinyinst_.sp_offset + 3 * tinyinst_.child_ptr_size;
    }

    if (cat == XED_CATEGORY_CALL) {
      stack_offset += tinyinst_.child_ptr_size;
    }

    MovIndirectTarget(module, inst, instruction_address, stack_offset);
  } else {
    // stack already set up, just push RBX
    tinyinst_.WriteCode(module, PUSH_B, sizeof(PUSH_B));
  }

  if (tinyinst_.child_ptr_size == 8) {
    size_t dispatch_off = use_icall_fast ? module->jt_icall_dispatch_offset
                                         : module->jt_dispatch_offset;
    if (dispatch_off) {
      tinyinst_.WriteCode(module, JMP, sizeof(JMP));
      FixDisp4(module, (int32_t)((int64_t)dispatch_off -
                                 (int64_t)module->instrumented_code_allocated));
      return;
    }
    tinyinst_.WriteCode(module, MOV_RBXRAX, sizeof(MOV_RBXRAX));
    tinyinst_.WriteCode(module, HASH_RBX_XOR12_SHL3, sizeof(HASH_RBX_XOR12_SHL3));
    tinyinst_.WriteCode(module, AND_RBX, sizeof(AND_RBX));
  } else {
    tinyinst_.WriteCode(module, MOV_EBXEAX, sizeof(MOV_EBXEAX));
    tinyinst_.WriteCode(module, AND_EBX, sizeof(AND_EBX));
  }
  FixDisp4(module, (int32_t)((JUMPTABLE_SIZE - 1) * tinyinst_.child_ptr_size));

  // add rbx, [jumptable_address]
  if (tinyinst_.child_ptr_size == 8) {
    size_t jt_addr_off = use_icall_fast ? module->jumptable_icall_address_offset
                                        : module->jumptable_address_offset;
    tinyinst_.WriteCode(module, ADD_RBXRIPRELATIVE, sizeof(ADD_RBXRIPRELATIVE));
    FixDisp4(module, (int32_t)((int64_t)jt_addr_off -
                               (int64_t)module->instrumented_code_allocated));
  } else {
    tinyinst_.WriteCode(module, ADD_EBXRIPRELATIVE, sizeof(ADD_EBXRIPRELATIVE));
    FixDisp4(module, (int32_t)((size_t)module->instrumented_code_remote +
                               module->jumptable_address_offset));
  }

  // jmp RBX
  tinyinst_.WriteCode(module, JMP_B, sizeof(JMP_B));
}

// Direct-call 2-entry polymorphic inline cache for x64 indirect CALLs
// Eliminates `call +5; jmp return_address` sandwich on hit and falls through to return_address.
void X86Assembler::InstrumentGlobalIndirectCallDirect(
    ModuleInfo *module,
    Instruction &inst,
    size_t instruction_address,
    const char *return_address,
    std::vector<char *> *queue,
    std::vector<std::pair<uint32_t, uint32_t>> *offset_fixes) {
  // Cold block layout (128 bytes = 0x80, 8-byte aligned at back of JIT buffer):
  // Slots 1, 2, 3 at +0x00, +0x14, +0x28 (each 0x14 = 20B):
  //   +0x00: cmp rax, [rip + cold_slot[k]] (7B)
  //   +0x07: jne short +0x0B -> next slot / ic_miss (2B)
  //   +0x09 (ic_hit[k]): pop rax (1B); call rel32(trans[k]) (5B); jmp rel32(after_ic) (5B)
  // +0x3C (ic_miss): int3/push rbx (1B); stack shuffle + lea rbx,[rip+after_ic] + jmp jt_icall_dispatch (31B -> +0x5B)
  // +0x5B..+0x5F: nop pad (5B)
  // +0x60..+0x7F: cold_slot[0..3] (4 * 8B = 32B)
  size_t cold_base = tinyinst_.AllocateColdCode(module, 0x80);
  unsigned char *cold = (unsigned char *)module->instrumented_code_local + cold_base;
  memset(cold, 0x90, 0x80);

  size_t ic_orig_slot_offset[MAX_IC_SLOTS] = {
      cold_base + 0x60, cold_base + 0x68, cold_base + 0x70, cold_base + 0x78};
  size_t ic_hit_offset[MAX_IC_SLOTS];
  size_t ic_jmp_disp_offset[MAX_IC_SLOTS];

  // Hot path: push rax; mov rax, [target]; cmp rax, [rip+cold_slot0]; jne cold_check1; pop rax; call trans0; (fallthrough!)
  tinyinst_.WriteCode(module, PUSH_A, sizeof(PUSH_A));
  int32_t stack_offset = tinyinst_.child_ptr_size;
  MovIndirectTarget(module, inst, instruction_address, stack_offset);

  tinyinst_.WriteCode(module, CMP_RAX, sizeof(CMP_RAX));
  size_t hot_cmp_end = module->instrumented_code_allocated;
  *(int32_t *)(module->instrumented_code_local + hot_cmp_end - 4) =
      (int32_t)((int64_t)ic_orig_slot_offset[0] - (int64_t)hot_cmp_end);

  tinyinst_.WriteCode(module, JNE_NEAR, sizeof(JNE_NEAR));
  size_t hot_jne_end = module->instrumented_code_allocated;
  *(int32_t *)(module->instrumented_code_local + hot_jne_end - 4) =
      (int32_t)((int64_t)cold_base - (int64_t)hot_jne_end);

  ic_hit_offset[0] = module->instrumented_code_allocated;
  tinyinst_.WriteCode(module, POP_A, sizeof(POP_A));
  tinyinst_.WriteCode(module, CALL, sizeof(CALL));
  ic_jmp_disp_offset[0] = module->instrumented_code_allocated - 4;

  // after_ic is immediately after slot 0's `call rel32(trans0)` (zero-jmp fallthrough!)
  size_t after_ic_offset = module->instrumented_code_allocated;
  size_t after_ic_remote = tinyinst_.GetCurrentInstrumentedAddress(module);
  tinyinst_.OnReturnAddress(module, (size_t)return_address, after_ic_remote);

  // Populate cold slots 1, 2, 3 (each 0x14 bytes, RSB-balanced call rel32)
  for (int slot = 1; slot < MAX_IC_SLOTS; slot++) {
    size_t s_off = (size_t)(slot - 1) * 0x14;
    size_t slot_data_rel = 0x60 + (size_t)slot * 8;
    memcpy(cold + s_off + 0x00, CMP_RAX, sizeof(CMP_RAX));
    *(int32_t *)(cold + s_off + 0x03) = (int32_t)((int64_t)slot_data_rel - (int64_t)(s_off + 0x07));
    cold[s_off + 0x07] = 0x75;  // jne short
    cold[s_off + 0x08] = 0x0B;  // +11 -> next slot or +0x3C (cold_ic_miss)
    ic_hit_offset[slot] = cold_base + s_off + 0x09;
    cold[s_off + 0x09] = 0x58;  // pop rax
    memcpy(cold + s_off + 0x0A, CALL, sizeof(CALL));
    ic_jmp_disp_offset[slot] = cold_base + s_off + 0x0B;
    size_t cold_ret_site_remote = (size_t)module->instrumented_code_remote + cold_base + s_off + 0x0F;
    tinyinst_.OnReturnAddress(module, (size_t)return_address, cold_ret_site_remote);
    cold[s_off + 0x0F] = 0xE9;  // jmp rel32(after_ic)
    *(int32_t *)(cold + s_off + 0x10) =
        (int32_t)((int64_t)after_ic_offset - (int64_t)(cold_base + s_off + 0x14));
  }

  // Pre-populate slots from previous runs if available
  uint32_t callsite_rva = (uint32_t)(instruction_address - module->min_address);
  uint64_t pre_orig[MAX_IC_SLOTS] = {0, 0, 0, 0};
  uint8_t pre_count = 0;
  auto known_it = module->known_ic_targets.find(callsite_rva);
  if (known_it != module->known_ic_targets.end()) {
    for (uint8_t i = 0; i < known_it->second.count && pre_count < MAX_IC_SLOTS; i++) {
      uint32_t rva = known_it->second.rva[i];
      auto bb_it = module->basic_blocks.find(rva);
      if (bb_it != module->basic_blocks.end()) {
        size_t trans_addr = (size_t)module->instrumented_code_remote + bb_it->second;
        size_t jmp_end_remote = (size_t)module->instrumented_code_remote + ic_jmp_disp_offset[pre_count] + 4;
        int64_t rel = (int64_t)trans_addr - (int64_t)jmp_end_remote;
        if (llabs(rel) <= 0x7FFFFFFF) {
          *(int32_t *)(module->instrumented_code_local + ic_jmp_disp_offset[pre_count]) = (int32_t)rel;
          pre_orig[pre_count] = (uint64_t)(module->min_address + rva);
          pre_count++;
        }
      }
    }
  }

  // Populate cold_ic_miss (+0x3C) and slots (+0x60..+0x7F)
  size_t ic_miss_offset = cold_base + 0x3C;
  size_t ic_miss_remote = (size_t)module->instrumented_code_remote + ic_miss_offset;
  cold[0x3C] = (pre_count == MAX_IC_SLOTS) ? 0x53 : 0xCC;  // push rbx or int3
  memcpy(cold + 0x3D, PUSH_RSP_MEM, sizeof(PUSH_RSP_MEM));       // 3B -> 0x40
  memcpy(cold + 0x40, MOV_RBX_RSP16, sizeof(MOV_RBX_RSP16));     // 5B -> 0x45
  memcpy(cold + 0x45, MOV_RSP8_RBX, sizeof(MOV_RSP8_RBX));       // 5B -> 0x4A
  memcpy(cold + 0x4A, LEA_RBX_RIP, sizeof(LEA_RBX_RIP));         // 7B -> 0x51
  *(int32_t *)(cold + 0x4D) = (int32_t)((int64_t)after_ic_offset - (int64_t)(cold_base + 0x51));
  memcpy(cold + 0x51, MOV_RSP16_RBX, sizeof(MOV_RSP16_RBX));     // 5B -> 0x56
  cold[0x56] = 0xE9;                                             // 5B -> 0x5B
  *(int32_t *)(cold + 0x57) = (int32_t)((int64_t)module->jt_icall_dispatch_offset - (int64_t)(cold_base + 0x5B));

  for (int slot = 0; slot < MAX_IC_SLOTS; slot++) {
    *(uint64_t *)(cold + 0x60 + (size_t)slot * 8) = pre_orig[slot];
  }
  tinyinst_.CommitCode(module, cold_base, 0x80);

  if (pre_count < MAX_IC_SLOTS) {
    InlineCacheInfo ic_info;
    ic_info.ic_miss_offset = ic_miss_offset;
    for (int slot = 0; slot < MAX_IC_SLOTS; slot++) {
      ic_info.ic_hit_offset[slot] = ic_hit_offset[slot];
      ic_info.ic_jmp_disp_offset[slot] = ic_jmp_disp_offset[slot];
      ic_info.ic_orig_slot_offset[slot] = ic_orig_slot_offset[slot];
      ic_info.populated_orig[slot] = (size_t)pre_orig[slot];
    }
    ic_info.callsite_rva = callsite_rva;
    ic_info.preserve_flags = false;
    ic_info.populated_count = pre_count;
    ic_info.max_slots = MAX_IC_SLOTS;
    module->br_ic_populate[ic_miss_remote] = ic_info;
  }

  uint32_t ret_off = (uint32_t)((size_t)return_address - (size_t)(module->min_address));
  if (module->basic_blocks.find(ret_off) == module->basic_blocks.end() &&
      tinyinst_.GetRegion(module, (size_t)return_address)) {
    tinyinst_.fallthrough_next = (char *)return_address;
  } else {
    tinyinst_.WriteCode(module, JMP, sizeof(JMP));
    tinyinst_.FixOffsetOrEnqueue(
        module,
        ret_off,
        (uint32_t)(module->instrumented_code_allocated - 4),
        queue,
        offset_fixes);
  }
}

// translates indirect jump or call
// using local jumptable
void X86Assembler::InstrumentLocalIndirect(ModuleInfo *module,
                                           Instruction &inst,
                                           size_t instruction_address,
                                           size_t bb_address) {
  if (xed_decoded_inst_get_category(&inst.xedd) != XED_CATEGORY_RET) {
    if (tinyinst_.sp_offset) {
      OffsetStack(module, -tinyinst_.sp_offset);
    }

    // push eflags
    // push RAX
    tinyinst_.WriteCode(module, PUSH_FA, sizeof(PUSH_FA));

    int32_t stack_offset = tinyinst_.sp_offset + 2 * tinyinst_.child_ptr_size;

    if (xed_decoded_inst_get_category(&inst.xedd) == XED_CATEGORY_CALL) {
      stack_offset += tinyinst_.child_ptr_size;
    }

    MovIndirectTarget(module, inst, instruction_address, stack_offset);
  } else {
    // stack already set up
  }

  // jmp [breakpoint]
  tinyinst_.WriteCode(module, JMP_MEM, sizeof(JMP_MEM));

  size_t breakpoint_address = tinyinst_.GetCurrentInstrumentedAddress(module);

  if (tinyinst_.child_ptr_size == 8) {
    FixDisp4(module, 1);
  } else {
    FixDisp4(module, (int32_t)(breakpoint_address + 1));
  }

  // int3
  Breakpoint(module);
  module->br_indirect_newtarget_list[breakpoint_address] = {
      module->instrumented_code_allocated, bb_address};

  // breakpoint_address
  if (tinyinst_.child_ptr_size == 8) {
    uint64_t address = (uint64_t)breakpoint_address;
    tinyinst_.WriteCode(module, &address, sizeof(address));
  } else {
    uint32_t address = (uint32_t)breakpoint_address;
    tinyinst_.WriteCode(module, &address, sizeof(address));
  }
}

// pushes return address on the target stack
void X86Assembler::PushReturnAddress(ModuleInfo *module,
                                     uint64_t return_address) {
  // printf("retun address: %llx\n", return_address);
  // write the original return address
  OffsetStack(module, -(int)tinyinst_.child_ptr_size);
  uint32_t return_lo = (uint32_t)(((uint64_t)return_address) & 0xFFFFFFFF);
  uint32_t return_hi = (uint32_t)(((uint64_t)return_address) >> 32);

  // mov dword ptr [sp], return_lo
  tinyinst_.WriteCode(module, WRITE_SP_IMM, sizeof(WRITE_SP_IMM));
  *(uint32_t *)(module->instrumented_code_local +
                module->instrumented_code_allocated - 4) = return_lo;

  if (tinyinst_.child_ptr_size == 8) {
    // mov dword ptr [sp+4], return_hi
    tinyinst_.WriteCode(module, WRITE_SP_4_IMM, sizeof(WRITE_SP_4_IMM));
    *(uint32_t *)(module->instrumented_code_local +
                  module->instrumented_code_allocated - 4) = return_hi;
  }
}

// outputs instruction into the translated code buffer
// fixes stuff like rip-relative addressing
void X86Assembler::FixInstructionAndOutput(
    ModuleInfo *module,
    Instruction &inst,
    const unsigned char *input,
    const unsigned char *input_address_remote,
    bool convert_call_to_jmp) {
  size_t mem_address = 0;
  bool rip_relative =
      IsRipRelative(module, inst, (size_t)input_address_remote, &mem_address);

  size_t original_instruction_size = xed_decoded_inst_get_length(&inst.xedd);

  bool needs_fixing = rip_relative || convert_call_to_jmp;

  // fast path
  // just copy instruction bytes without encoding
  if (!needs_fixing) {
    tinyinst_.WriteCode(module, (void *)input, original_instruction_size);
    return;
  }

  unsigned int olen;
  xed_encoder_request_init_from_decode(&inst.xedd);
  xed_error_enum_t xed_error;
  unsigned char tmp[15];

  if (convert_call_to_jmp) {
    xed_encoder_request_set_iclass(&inst.xedd, XED_ICLASS_JMP);
  }

  if (!rip_relative) {
    xed_error = xed_encode(&inst.xedd, tmp, sizeof(tmp), &olen);
    if (xed_error != XED_ERROR_NONE) {
      FATAL("Error encoding instruction");
    }
    tinyinst_.WriteCode(module, tmp, olen);
    return;
  }

  size_t instruction_end_addr;
  int64_t fixed_disp;

  instruction_end_addr = (size_t)module->instrumented_code_remote +
                         module->instrumented_code_allocated +
                         original_instruction_size;

  // encode an instruction once just to get the instruction size
  // as it needs not be the original size
  fixed_disp = (int64_t)(mem_address) - (int64_t)(instruction_end_addr);

  if (llabs(fixed_disp) > 0x7FFFFFFF) {
    WARN("Offset larger than 2G");
    tinyinst_.InvalidInstruction(module);
    return;
  }

  // Fast path: patch disp32 in-place without invoking xed_encode
  if (!convert_call_to_jmp) {
    uint32_t memops = xed_decoded_inst_number_of_memory_operands(&inst.xedd);
    uint32_t imm_bytes = xed_decoded_inst_get_immediate_width(&inst.xedd);
    if (original_instruction_size >= imm_bytes + 4) {
      for (uint32_t i = 0; i < memops; i++) {
        xed_reg_enum_t base = xed_decoded_inst_get_base_reg(&inst.xedd, i);
        if ((base == XED_REG_RIP || base == XED_REG_EIP || base == XED_REG_IP) &&
            xed_decoded_inst_get_memory_displacement_width(&inst.xedd, i) == 4) {
          int32_t orig_disp = (int32_t)xed_decoded_inst_get_memory_displacement(&inst.xedd, i);
          size_t disp_off = original_instruction_size - imm_bytes - 4;
          int32_t check_disp;
          memcpy(&check_disp, input + disp_off, 4);
          if (check_disp == orig_disp) {
            tinyinst_.WriteCode(module, (void *)input, original_instruction_size);
            *(int32_t *)(module->instrumented_code_local +
                         module->instrumented_code_allocated - imm_bytes - 4) =
                (int32_t)fixed_disp;
            return;
          }
          break;
        }
      }
    }
  }

  xed_encoder_request_set_memory_displacement(&inst.xedd, fixed_disp, 4);
  xed_error = xed_encode(&inst.xedd, tmp, sizeof(tmp), &olen);
  if (xed_error != XED_ERROR_NONE) {
    FATAL("Error encoding instruction");
  }

  size_t out_instruction_size = olen;
  if (out_instruction_size == original_instruction_size) {
    tinyinst_.WriteCode(module, tmp, olen);
    return;
  }
  if ((module->instrumented_code_allocated + out_instruction_size) >
      module->instrumented_code_size) {
    FATAL("Insufficient memory allocated for instrumented code");
  }

  instruction_end_addr = (size_t)module->instrumented_code_remote +
                         module->instrumented_code_allocated +
                         out_instruction_size;

  fixed_disp = (int64_t)(mem_address) - (int64_t)(instruction_end_addr);

  if (llabs(fixed_disp) > 0x7FFFFFFF) FATAL("Offset larger than 2G");

  xed_encoder_request_set_memory_displacement(&inst.xedd, fixed_disp, 4);
  xed_error = xed_encode(&inst.xedd,
                         (unsigned char *)(module->instrumented_code_local +
                                           module->instrumented_code_allocated),
                         (uint32_t)(module->instrumented_code_size -
                                    module->instrumented_code_allocated),
                         &olen);

  if (xed_error != XED_ERROR_NONE) {
    FATAL("Error encoding instruction");
  }
  if (olen != out_instruction_size) {
    FATAL("Unexpected instruction size");
  }

  module->instrumented_code_allocated += olen;
}

bool X86Assembler::DecodeInstruction(Instruction &inst,
                                     const unsigned char *buffer,
                                     unsigned int buffer_size) {
  xed_state_t dstate;
  dstate.mmode = (xed_machine_mode_enum_t)tinyinst_.child_ptr_size == 8
                     ? XED_MACHINE_MODE_LONG_64
                     : XED_MACHINE_MODE_LEGACY_32;
  dstate.stack_addr_width = (xed_address_width_enum_t)tinyinst_.child_ptr_size;

  xed_decoded_inst_zero_set_mode(&inst.xedd, &dstate);
  xed_error_enum_t xed_error = xed_decode(&inst.xedd, buffer, buffer_size);

  if (xed_error != XED_ERROR_NONE) return false;

  if (tinyinst_.child_ptr_size == 8) {
    if (xed_decoded_inst_get_attribute(&inst.xedd, XED_ATTRIBUTE_RING0)) {
      return false;
    }
    if (xed_decoded_inst_get_iclass(&inst.xedd) == XED_ICLASS_MOV &&
        xed_decoded_inst_get_memory_displacement_width(&inst.xedd, 0) == 8) {
      uint64_t addr = (uint64_t)xed_decoded_inst_get_memory_displacement(&inst.xedd, 0);
      uint64_t top = addr >> 47;
      if (top != 0 && top != 0x1FFFFULL) {
        return false;
      }
    }
  }

  inst.address = (size_t)buffer;
  inst.length = xed_decoded_inst_get_length(&inst.xedd);
  inst.bbend = false;
  xed_category_enum_t category = xed_decoded_inst_get_category(&inst.xedd);
  xed_iclass_enum_t iclass = xed_decoded_inst_get_iclass(&inst.xedd);

  switch (category) {
    case XED_CATEGORY_CALL:
    case XED_CATEGORY_RET:
    case XED_CATEGORY_UNCOND_BR:
    case XED_CATEGORY_COND_BR:
      inst.bbend = true;
      break;
    default:
      break;
  }

  if((iclass == XED_ICLASS_XABORT) || (iclass == XED_ICLASS_XEND)) { inst.bbend = false; }
  else if(iclass == XED_ICLASS_XBEGIN) {
    const xed_inst_t *xi = xed_decoded_inst_inst(&inst.xedd);
    const xed_operand_t *op = xed_inst_operand(xi, 0);
    xed_operand_enum_t operand_name = xed_operand_name(op);
    if (operand_name != XED_OPERAND_RELBR) {
      inst.bbend = false;
    }
  }

  if (category == XED_CATEGORY_RET && iclass == XED_ICLASS_RET_NEAR) {
    inst.iclass = InstructionClass::RET;
  }
  else if(iclass == XED_ICLASS_JMP) {
    inst.iclass = InstructionClass::IJUMP;
  }
  else if(iclass == XED_ICLASS_CALL_NEAR) {
    inst.iclass = InstructionClass::ICALL;
  }
  else {
    inst.iclass = InstructionClass::OTHER;
  }
  return true;
}

// fixes an offset in the jump instruction (at offset jmp_offset in the
// instrumented code) to jump to the given basic block (at offset bb in the
// original code)
void X86Assembler::FixOffset(ModuleInfo *module,
                             uint32_t jmp_offset,
                             uint32_t target_offset) {
  int32_t jmp_relative_offset =
    (int32_t)target_offset - (int32_t)(jmp_offset + 4);
  *(int32_t *)(module->instrumented_code_local + jmp_offset) =
    jmp_relative_offset;
}

static unsigned char GetJcc32Opcode(xed_iclass_enum_t iclass) {
  switch (iclass) {
    case XED_ICLASS_JO:   return 0x80;
    case XED_ICLASS_JNO:  return 0x81;
    case XED_ICLASS_JB:   return 0x82;
    case XED_ICLASS_JNB:  return 0x83;
    case XED_ICLASS_JZ:   return 0x84;
    case XED_ICLASS_JNZ:  return 0x85;
    case XED_ICLASS_JBE:  return 0x86;
    case XED_ICLASS_JNBE: return 0x87;
    case XED_ICLASS_JS:   return 0x88;
    case XED_ICLASS_JNS:  return 0x89;
    case XED_ICLASS_JP:   return 0x8A;
    case XED_ICLASS_JNP:  return 0x8B;
    case XED_ICLASS_JL:   return 0x8C;
    case XED_ICLASS_JNL:  return 0x8D;
    case XED_ICLASS_JLE:  return 0x8E;
    case XED_ICLASS_JNLE: return 0x8F;
    default:              return 0;
  }
}

void X86Assembler::HandleBasicBlockEnd(
    const char *address,
    ModuleInfo *module,
    std::vector<char *> *queue,
    std::vector<std::pair<uint32_t, uint32_t>> *offset_fixes,
    Instruction &inst,
    const char *code_ptr,
    size_t offset,
    size_t last_offset) {

  xed_error_enum_t xed_error;
  xed_category_enum_t category = xed_decoded_inst_get_category(&inst.xedd);
  if (category == XED_CATEGORY_RET) {
    TinyInst::IndirectInstrumentation ii_mode =
      tinyinst_.ShouldInstrumentIndirect(module,
                                         inst,
                                         (size_t)address + last_offset);

    if (ii_mode != TinyInst::IndirectInstrumentation::II_NONE) {
      InstrumentRet(module, inst, (size_t)address + last_offset, ii_mode,
                    (size_t)address);
    } else {
      FixInstructionAndOutput(
        module,
        inst,
        (unsigned char *)(code_ptr + last_offset),
        (unsigned char *)(address + last_offset));
    }

  } else if (category == XED_CATEGORY_COND_BR) {
    // j* target_address
    // gets instrumented as:
    //   j* label
    //   <edge instrumentation>
    //   jmp continue_address
    // label:
    //   <edge instrumentation>
    //   jmp target_address

    // must have an operand
    const xed_inst_t *xi = xed_decoded_inst_inst(&inst.xedd);
    const xed_operand_t *op = xed_inst_operand(xi, 0);
    xed_operand_enum_t operand_name = xed_operand_name(op);

    if (operand_name != XED_OPERAND_RELBR) {
      FATAL("Error getting branch target");
    }

    int32_t disp = (int32_t)xed_decoded_inst_get_branch_displacement(&inst.xedd);
    uint32_t disp_width =
        xed_decoded_inst_get_branch_displacement_width(&inst.xedd);
    if (disp_width == 0) {
      FATAL("Error getting branch target");
    }

    const char *target_address1 = address + offset;
    const char *target_address2 = address + offset + disp;

    // Fast path for BB coverage (no edge instrumentation):
    // emit direct `jcc rel32(target_address2)` + fallthrough to `target_address1`
    unsigned char jcc_op = GetJcc32Opcode(xed_decoded_inst_get_iclass(&inst.xedd));
    if (!tinyinst_.HasEdgeInstrumentation() && jcc_op != 0 &&
        tinyinst_.GetModule((size_t)target_address2) == module) {
      unsigned char jcc32[6] = {0x0F, jcc_op, 0x00, 0x00, 0x00, 0x00};
      tinyinst_.WriteCode(module, jcc32, sizeof(jcc32));
      tinyinst_.FixOffsetOrEnqueue(
          module,
          (uint32_t)((size_t)target_address2 - (size_t)(module->min_address)),
          (uint32_t)(module->instrumented_code_allocated - 4),
          queue,
          offset_fixes);

      uint32_t target1_off = (uint32_t)((size_t)target_address1 - (size_t)(module->min_address));
      if (module->basic_blocks.find(target1_off) == module->basic_blocks.end() &&
          tinyinst_.GetRegion(module, (size_t)target_address1)) {
        tinyinst_.fallthrough_next = (char *)target_address1;
      } else {
        tinyinst_.WriteCode(module, JMP, sizeof(JMP));
        tinyinst_.FixOffsetOrEnqueue(
            module,
            target1_off,
            (uint32_t)(module->instrumented_code_allocated - 4),
            queue,
            offset_fixes);
      }
      return;
    }

    // preliminary encode jump instruction
    // displacement might be changed later as we don't know
    // the size of edge instrumentation yet
    // assuming 0 for now
    int32_t fixed_disp = sizeof(JMP);
    unsigned char encoded[15];
    unsigned int olen;
    unsigned int jump_size;
    xed_encoder_request_init_from_decode(&inst.xedd);
    xed_encoder_request_set_branch_displacement(&inst.xedd,
                                                fixed_disp,
                                                disp_width);
    xed_error = xed_encode(&inst.xedd, encoded, sizeof(encoded), &olen);
    if (xed_error != XED_ERROR_NONE) {
      FATAL("Error encoding instruction");
    }
    jump_size = olen;
    size_t jump_start_offset = module->instrumented_code_allocated;
    tinyinst_.WriteCode(module, encoded, jump_size);
    size_t jump_end_offset = module->instrumented_code_allocated;

    // instrument the 1st edge
    tinyinst_.InstrumentEdge(module, module, (size_t)address,
                             (size_t)target_address1);

    // jmp target_address1
    tinyinst_.WriteCode(module, JMP, sizeof(JMP));

    tinyinst_.FixOffsetOrEnqueue(
        module,
        (uint32_t)((size_t)target_address1 - (size_t)(module->min_address)),
        (uint32_t)(module->instrumented_code_allocated - 4), queue,
        offset_fixes);

    // time to fix that conditional jump offset
    if ((module->instrumented_code_allocated - jump_end_offset) != fixed_disp) {
      fixed_disp =
          (int32_t)(module->instrumented_code_allocated - jump_end_offset);
      xed_encoder_request_set_branch_displacement(&inst.xedd,
                                                  fixed_disp,
                                                  disp_width);
      xed_error = xed_encode(&inst.xedd, encoded, sizeof(encoded), &olen);
      if (xed_error != XED_ERROR_NONE) {
        FATAL("Error encoding instruction");
      }
      if (jump_size != olen) {
        FATAL("Instruction size changed?");
      }
      tinyinst_.WriteCodeAtOffset(module, jump_start_offset, encoded,
                                  jump_size);
    }

    if (tinyinst_.GetModule((size_t)target_address2) != module) {
      tinyinst_.OutsideJump(module, (size_t)target_address2);
      return;
    }

    // instrument the 2nd edge
    tinyinst_.InstrumentEdge(module, module, (size_t)address,
                             (size_t)target_address2);

    // jmp target_address2
    tinyinst_.WriteCode(module, JMP, sizeof(JMP));

    tinyinst_.FixOffsetOrEnqueue(
        module,
        (uint32_t)((size_t)target_address2 - (size_t)(module->min_address)),
        (uint32_t)(module->instrumented_code_allocated - 4),
        queue,
        offset_fixes);

  } else if (category == XED_CATEGORY_UNCOND_BR) {
    // must have an operand
    const xed_inst_t *xi = xed_decoded_inst_inst(&inst.xedd);
    const xed_operand_t *op = xed_inst_operand(xi, 0);

    xed_operand_enum_t operand_name = xed_operand_name(op);

    if (operand_name == XED_OPERAND_RELBR) {
      // jmp address
      // gets instrumented as:
      // jmp fixed_address

      int32_t disp = (int32_t)xed_decoded_inst_get_branch_displacement(&inst.xedd);
      uint32_t disp_width =
          xed_decoded_inst_get_branch_displacement_width(&inst.xedd);
      if (disp_width == 0) {
        FATAL("Error getting branch target");
      }

      const char *target_address = address + offset + disp;

      if (tinyinst_.GetModule((size_t)target_address) != module) {
        tinyinst_.OutsideJump(module, (size_t)target_address);
        return;
      }

      uint32_t target_off =
          (uint32_t)((size_t)target_address - (size_t)(module->min_address));
      if (module->basic_blocks.find(target_off) == module->basic_blocks.end() &&
          tinyinst_.GetRegion(module, (size_t)target_address)) {
        tinyinst_.fallthrough_next = (char *)target_address;
      } else {
        // jmp target_address
        tinyinst_.WriteCode(module, JMP, sizeof(JMP));

        tinyinst_.FixOffsetOrEnqueue(
            module,
            target_off,
            (uint32_t)(module->instrumented_code_allocated - 4), queue,
            offset_fixes);
      }

    } else {
      if (module->warbird_entry_bp != 0 &&
          tinyinst_.child_ptr_size == 8 &&
          xed_decoded_inst_number_of_memory_operands(&inst.xedd) > 0 &&
          xed_decoded_inst_get_base_reg(&inst.xedd, 0) == XED_REG_RIP) {
        int64_t mem_disp = xed_decoded_inst_get_memory_displacement(&inst.xedd, 0);
        size_t target_mem = (size_t)address + offset + (size_t)mem_disp;
        if (target_mem == module->warbird_ntqsi_iat_addr) {
          tinyinst_.WriteCode(module, JMP, sizeof(JMP));
          FixOffset(module,
                    (uint32_t)(module->instrumented_code_allocated - 4),
                    (uint32_t)module->warbird_trampoline_offset);
          return;
        }
      }

      TinyInst::IndirectInstrumentation ii_mode =
        tinyinst_.ShouldInstrumentIndirect(module,
                                           inst,
                                           (size_t)address + last_offset);

      if (ii_mode != TinyInst::IndirectInstrumentation::II_NONE) {
        tinyinst_.InstrumentIndirect(module, inst,
                                     (size_t)address + last_offset, ii_mode,
                                     (size_t)address);
      } else {
        FixInstructionAndOutput(
          module,
          inst,
          (unsigned char *)(code_ptr + last_offset),
          (unsigned char *)(address + last_offset));
      }
    }

  } else if (category == XED_CATEGORY_CALL) {
    // must have an operand
    const xed_inst_t *xi = xed_decoded_inst_inst(&inst.xedd);
    const xed_operand_t *op = xed_inst_operand(xi, 0);

    xed_operand_enum_t operand_name = xed_operand_name(op);

    if (operand_name == XED_OPERAND_RELBR) {
      // call target_address
      // gets instrumented as:
      //   call label
      //   jmp return_address
      // label:
      //   jmp target_address

      int32_t disp = (int32_t)xed_decoded_inst_get_branch_displacement(&inst.xedd);
      uint32_t disp_width =
          xed_decoded_inst_get_branch_displacement_width(&inst.xedd);
      if (disp_width == 0) {
        FATAL("Error getting branch target");
      }

      const char *return_address = address + offset;
      const char *call_address = address + offset + disp;

      // fix the displacement and emit the call
      if (!tinyinst_.patch_return_addresses) {
        if (tinyinst_.GetModule((size_t)call_address) == module) {
          // Direct intra-module call + fallthrough return block
          tinyinst_.WriteCode(module, CALL, sizeof(CALL));
          tinyinst_.FixOffsetOrEnqueue(
              module,
              (uint32_t)((size_t)call_address - (size_t)(module->min_address)),
              (uint32_t)(module->instrumented_code_allocated - 4),
              queue,
              offset_fixes);

          size_t translated_return_address = tinyinst_.GetCurrentInstrumentedAddress(module);
          tinyinst_.OnReturnAddress(module, (size_t)return_address, translated_return_address);

          uint32_t ret_off = (uint32_t)((size_t)return_address - (size_t)(module->min_address));
          if (module->basic_blocks.find(ret_off) == module->basic_blocks.end() &&
              tinyinst_.GetRegion(module, (size_t)return_address)) {
            tinyinst_.fallthrough_next = (char *)return_address;
          } else {
            tinyinst_.WriteCode(module, JMP, sizeof(JMP));
            tinyinst_.FixOffsetOrEnqueue(
                module,
                ret_off,
                (uint32_t)(module->instrumented_code_allocated - 4),
                queue,
                offset_fixes);
          }
          return;
        }

        // Cross-module call trampoline: call +5; jmp return_address; OutsideJump(call_address)
        tinyinst_.WriteCode(module, CALL, sizeof(CALL));
        FixDisp4(module, sizeof(JMP));

        size_t translated_return_address = tinyinst_.GetCurrentInstrumentedAddress(module);
        tinyinst_.OnReturnAddress(module, (size_t)return_address, translated_return_address);

        // jmp return_address
        tinyinst_.WriteCode(module, JMP, sizeof(JMP));

        tinyinst_.FixOffsetOrEnqueue(
            module,
            (uint32_t)((size_t)return_address - (size_t)(module->min_address)),
            (uint32_t)(module->instrumented_code_allocated - 4), queue,
            offset_fixes);

        tinyinst_.OutsideJump(module, (size_t)call_address);
        return;

      } else {
        PushReturnAddress(module, (uint64_t)return_address);

        if (tinyinst_.GetModule((size_t)call_address) != module) {
          tinyinst_.OutsideJump(module, (size_t)call_address);
          return;
        }

        // jmp call_address
        tinyinst_.WriteCode(module, JMP, sizeof(JMP));

        tinyinst_.FixOffsetOrEnqueue(
            module,
            (uint32_t)((size_t)call_address - (size_t)(module->min_address)),
            (uint32_t)(module->instrumented_code_allocated - 4), queue,
            offset_fixes);

        // done, we don't need to do anything else as return gets redirected
        // later
      }

    } else /* CALL, operand_name != XED_OPERAND_RELBR */ {
      const char *return_address = address + offset;

      if (module->warbird_entry_bp != 0 &&
          tinyinst_.child_ptr_size == 8 &&
          xed_decoded_inst_number_of_memory_operands(&inst.xedd) > 0 &&
          xed_decoded_inst_get_base_reg(&inst.xedd, 0) == XED_REG_RIP) {
        int64_t mem_disp = xed_decoded_inst_get_memory_displacement(&inst.xedd, 0);
        size_t target_mem = (size_t)address + offset + (size_t)mem_disp;
        if (target_mem == module->warbird_ntqsi_iat_addr) {
          if (tinyinst_.patch_return_addresses) {
            PushReturnAddress(module, (uint64_t)return_address);
            tinyinst_.WriteCode(module, JMP, sizeof(JMP));
            FixOffset(module,
                      (uint32_t)(module->instrumented_code_allocated - 4),
                      (uint32_t)module->warbird_trampoline_offset);
          } else {
            tinyinst_.WriteCode(module, CALL, sizeof(CALL));
            FixOffset(module,
                      (uint32_t)(module->instrumented_code_allocated - 4),
                      (uint32_t)module->warbird_trampoline_offset);

            size_t translated_return_address = tinyinst_.GetCurrentInstrumentedAddress(module);
            tinyinst_.OnReturnAddress(module, (size_t)return_address, translated_return_address);

            uint32_t ret_off = (uint32_t)((size_t)return_address - (size_t)(module->min_address));
            if (module->basic_blocks.find(ret_off) == module->basic_blocks.end() &&
                tinyinst_.GetRegion(module, (size_t)return_address)) {
              tinyinst_.fallthrough_next = (char *)return_address;
            } else {
              tinyinst_.WriteCode(module, JMP, sizeof(JMP));
              tinyinst_.FixOffsetOrEnqueue(
                  module,
                  ret_off,
                  (uint32_t)(module->instrumented_code_allocated - 4), queue,
                  offset_fixes);
            }
          }
          return;
        }
      }

      TinyInst::IndirectInstrumentation ii_mode =
        tinyinst_.ShouldInstrumentIndirect(module,
                                           inst,
                                           (size_t)address + last_offset);

      if (ii_mode != TinyInst::IndirectInstrumentation::II_NONE) {
        if (tinyinst_.patch_return_addresses) {
          PushReturnAddress(module, (uint64_t)return_address);

          tinyinst_.InstrumentIndirect(module, inst,
                                       (size_t)address + last_offset,
                                       ii_mode,
                                       (size_t)address);

        } else {
          if (tinyinst_.child_ptr_size == 8 &&
              tinyinst_.sp_offset == 0 &&
              ii_mode == TinyInst::IndirectInstrumentation::II_GLOBAL &&
              !tinyinst_.HasEdgeInstrumentation() &&
              module->jt_icall_dispatch_offset != 0) {
            InstrumentGlobalIndirectCallDirect(
                module, inst, (size_t)address + last_offset,
                return_address, queue, offset_fixes);
          } else {
            //   call label
            //   jmp return_address
            //  label:
            //    <indirect instrumentation>

            tinyinst_.WriteCode(module, CALL, sizeof(CALL));
            FixDisp4(module, sizeof(JMP));

            size_t translated_return_address = tinyinst_.GetCurrentInstrumentedAddress(module);
            tinyinst_.OnReturnAddress(module, (size_t)return_address, translated_return_address);

            tinyinst_.WriteCode(module, JMP, sizeof(JMP));

            tinyinst_.FixOffsetOrEnqueue(
                module,
                (uint32_t)((size_t)return_address -
                           (size_t)(module->min_address)),
                (uint32_t)(module->instrumented_code_allocated - 4), queue,
                offset_fixes);

            tinyinst_.InstrumentIndirect(module, inst,
                                         (size_t)address + last_offset, ii_mode,
                                         (size_t)address);
          }
        }

      } else {
        if (tinyinst_.patch_return_addresses) {
          PushReturnAddress(module, (uint64_t)return_address);
          // xed_decoded_inst_t jmp;
          // CallToJmp(&xedd, &jmp);
          FixInstructionAndOutput(
            module,
            inst,
            (unsigned char *)(code_ptr + last_offset),
            (unsigned char *)(address + last_offset), true);
        } else {
          FixInstructionAndOutput(
            module,
            inst,
            (unsigned char *)(code_ptr + last_offset),
            (unsigned char *)(address + last_offset));

          size_t translated_return_address = tinyinst_.GetCurrentInstrumentedAddress(module);
          tinyinst_.OnReturnAddress(module, (size_t)return_address, translated_return_address);

          uint32_t ret_off = (uint32_t)((size_t)return_address - (size_t)(module->min_address));
          if (module->basic_blocks.find(ret_off) == module->basic_blocks.end() &&
              tinyinst_.GetRegion(module, (size_t)return_address)) {
            tinyinst_.fallthrough_next = (char *)return_address;
          } else {
            tinyinst_.WriteCode(module, JMP, sizeof(JMP));
            tinyinst_.FixOffsetOrEnqueue(
                module,
                ret_off,
                (uint32_t)(module->instrumented_code_allocated - 4), queue,
                offset_fixes);
          }
        }
      }
    }
  }
}

void X86Assembler::Init() {
  xed_tables_init();
}
