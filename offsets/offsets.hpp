#pragma once
#include <cstdint>

/*
 * LockDownBrowser 2.1.6.0.3
 *
 * [V] verified against a live 2.1.6.0.3 process, [S] static only.
 * 0x00 bytes inside a RIP-relative displacement are wildcards
 */
namespace ldb {

namespace build {
    static constexpr uint32_t TIMESTAMP_20603 = 0x6AF10675;
    static constexpr uint32_t IMAGE_SIZE_20603 = 20977592;
    static constexpr uint32_t TEXT_RVA = 0x1000;
    static constexpr uint32_t TEXT_SIZE_20603 = 0xB18800;
    static constexpr uint32_t ENTRY_RVA = 0x7EE0;              // [V]
    static constexpr uint32_t RDATA_RVA_20603 = 0xB1A000;
    static constexpr uint32_t DATA_RVA_20603  = 0xCC1000;
}

namespace akd {

    static constexpr uint32_t RVA_PARENT_20603 = 0x2C6710;      // [V]
    static constexpr uint32_t SIZE_PARENT_20603 = 5086;
    static constexpr const uint8_t SIG_PARENT[] = {
        0x48,0x89,0x5C,0x24,0x08, 0x48,0x89,0x74,0x24,0x10, 0x57,
        0x48,0x83,0xEC,0x70, 0x48,0x8B,0x05,0x00,0x00,0x00,0x00,
        0x48,0x33,0xC4};

    static constexpr uint32_t RVA_WRAP_REFL_20603 = 0x27E880;   // [V] reflection-load detection
    static constexpr uint32_t SIZE_WRAP_REFL = 1949;
    static constexpr const uint8_t SIG_WRAP_REFL_FULL[] = {
        0x48,0x89,0x5C,0x24,0x10, 0x48,0x89,0x74,0x24,0x18, 0x57,
        0x41,0x54,0x41,0x55,0x41,0x56,0x41,0x57,
        0x48,0x81,0xEC,0x80,0x01,0x00,0x00, 0x48,0x8B,0x05,0x00,0x00,0x00,0x00};

    static constexpr uint32_t RVA_WRAP_THREAD_20603 = 0x280070; // [V] thread-hack detection
    static constexpr uint32_t SIZE_WRAP_THREAD = 966;
    static constexpr const uint8_t SIG_WRAP_THREAD_FULL[] = {
        0x48,0x89,0x5C,0x24,0x10, 0x48,0x89,0x74,0x24,0x18, 0x57,
        0x41,0x56,0x41,0x57,
        0x48,0x81,0xEC,0xC0,0x00,0x00,0x00, 0x48,0x8B,0x05,0x00,0x00,0x00,0x00};

    static constexpr uint32_t RVA_HELP_THREAD_20603 = 0x2F230;  // [V] driver thread-info path
    static constexpr uint32_t SIZE_HELP_THREAD_20603 = 5913;
    static constexpr const uint8_t SIG_HELP_THREAD[] = {
        0x48,0x89,0x5C,0x24,0x18, 0x55,0x56,0x57, 0x41,0x54,0x41,0x55,
        0x41,0x56,0x41,0x57, 0x48,0x8D,0xAC,0x24,0x00,0xFF,0xFF,0xFF,
        0x48,0x81,0xEC,0x00,0x02,0x00,0x00};

    static constexpr uint32_t RVA_INIT_STUB_20603 = 0x27A4F0;   // [V]
    static constexpr uint32_t SIZE_INIT_STUB = 327;
    static constexpr const uint8_t SIG_INIT_STUB[] = {
        0x48,0x89,0x5C,0x24,0x18, 0x55,0x56,0x57,
        0x48,0x83,0xEC,0x20, 0x48,0x8B,0xF1, 0xB9,0x20,0x00,0x00,0x00, 0xE8};
    static constexpr uint32_t RVA_GSO_STORE_20603 = 0x27A550;    // mov [rip+disp], rdi

    static constexpr uint32_t RVA_STEP1_20603 = 0x3DB40;        // [V]
    static constexpr uint32_t SIZE_STEP1 = 3047;
    static constexpr const uint8_t SIG_STEP1[] = {
        0x48,0x89,0x4C,0x24,0x08, 0x55,0x53,0x56,0x57, 0x41,0x54,0x41,0x55,
        0x41,0x56,0x41,0x57, 0x48,0x8D,0x6C,0x24,0xE1, 0x48,0x81,0xEC,0xC8,
        0x00,0x00,0x00};

    static constexpr uint32_t RVA_STEP2_20603 = 0x23460;        // [V]
    static constexpr uint32_t SIZE_STEP2 = 3200;
    static constexpr const uint8_t SIG_STEP2[] = {
        0x48,0x89,0x4C,0x24,0x08, 0x53,0x55,0x56,0x57, 0x41,0x54,0x41,0x55,
        0x41,0x56,0x41,0x57, 0x48,0x83,0xEC,0x38, 0x4C,0x8D,0x4C,0x24,0x78,
        0xBB,0xC6,0xB4,0x00,0x00};
};

namespace gso {
    enum : uint32_t {
        VTABLE_1   = 0x00,   // ptr, set to 0 by init_stub
        VTABLE_2   = 0x08,   // qword, set to 2
        UNKNOWN_10 = 0x10,   // qword, 0
        UNKNOWN_18 = 0x18,   // qword, 0
        UNKNOWN_50 = 0x50,   // int32, -1
        UNKNOWN_54 = 0x54,   // qword, 0
        SUBOBJ_A   = 0x60,   // ptr to a 0x78-byte self-linked node (see NODE_*)
        UNKNOWN_68 = 0x68,   // qword, 0
        SUBOBJ_B   = 0x70,   // ptr to a second 0x78-byte node
        UNKNOWN_78 = 0x78,   // qword, 0
        FLAG_0C0   = 0xC0,   // byte, 0
        FLAG_108   = 0x108,  // byte, 0
        FLAG_150   = 0x150,  // byte, 0
        SIZE       = 0x158,
    };

    enum : uint32_t {
        NODE_SELF_0  = 0x00, // ptr -> self
        NODE_SELF_8  = 0x08, // ptr -> self
        NODE_SELF_10 = 0x10, // ptr -> self
        NODE_WORD_18 = 0x18, // uint16 = 0x101
        NODE_SIZE    = 0x78,
    };

    static constexpr uintptr_t GLOBAL_PTR_20603 = 0x140CFEEE0;   // [V]

    inline uintptr_t offset_to_va(uintptr_t gso_base, uint32_t offset) {
        return gso_base + offset;
    }
};

namespace akd_ctx {
    enum : uint32_t {
        GSO_PTR      = 0x08,   // ptr written by init_stub
        SUBOBJ_BASE  = 0x10,   // passed to step2 and msg_0x0D
        FLAG_0C0     = 0xC0,
        FLAG_108     = 0x108,
        FLAG_150     = 0x150,
        RESULT       = 0x178,  // byte, set to 1 by init_stub after step1/step2
        COUNTER_B0   = 0x1B0,
        FLAG_B9      = 0x1B9,
        SUBOBJ_210   = 0x210,
        COUNTER_248  = 0x248,
        FLAG_250     = 0x250,
        PARENT_DWORD = 0x5F70, // compared against 4 by akd.parent
        PARENT_PTR   = 0x5F78,
        PARENT_DWORD2= 0x5F80,
        PARENT_DWORD3= 0x5F84,
        PARENT_BYTE  = 0x5F88,
        PARENT_DWORD4= 0x6BC8,
        PARENT_DWORD5= 0x6BCC,
    };
};

namespace globals {

    static constexpr uintptr_t GS_COOKIE_RESULT_20603  = 0x140CFEEB8;
    static constexpr uintptr_t GS_COOKIE_STR_20603     = 0x140CFEEB9;
    static constexpr uintptr_t SEC_CHK_DWORD_1_20603   = 0x140CFEE70;
    static constexpr uintptr_t SEC_CHK_DWORD_2_20603   = 0x140CFEEA8;
    static constexpr uintptr_t SEC_INIT_PTR_1_20603    = 0x140CFEE78;
    static constexpr uintptr_t SEC_INIT_PTR_2_20603    = 0x140CFEE80;
    static constexpr uintptr_t SEC_INIT_PTR_3_20603    = 0x140CFEE90;
    static constexpr uintptr_t SEC_INIT_DWORD_20603    = 0x140CFEE98;

    static constexpr uintptr_t PARENT_MAIN_OBJ_20603     = 0x140CFEFA0;  // [S]
    static constexpr uintptr_t PARENT_SECOND_OBJ_20603   = 0x140CFEFC0;  // [S]
    static constexpr uintptr_t PARENT_TERTIARY_OBJ_20603 = 0x140CFEF80;  // [S]
    static constexpr uintptr_t THREADHACKS_TARG_20603    = 0x140CFEF88;  // [S]

    static constexpr uintptr_t MONITOR_PROC_ID_20603   = 0x140D04AD0;  // [S]
    static constexpr uintptr_t MONITOR_THREAD_ID_20603 = 0x140D04AB8;  // [S]
    static constexpr uintptr_t MONITOR_GLOB_ID_20603   = 0x140D05590;  // [S]
    static constexpr uintptr_t MONITOR_PTR_20603       = 0x140CFAE48;  // [S]
    static constexpr uintptr_t MONITOR_DWORD_20603     = 0x140CF9C78;  // [S] = 0x47B33B74

    static constexpr uintptr_t AKD_SHARED_BLOCK_20603  = 0x140CE52C0;
};

namespace funcs {
    static constexpr uintptr_t ENTRY_POINT_20603 = 0x140007EE0;  // [V]
    static constexpr uintptr_t SEC_INIT_20603    = 0x140001020;  // [V] same RVA

    static constexpr uintptr_t APDRV_WRAP_1_20603 = 0x140005E90;  // [S] 45 B, stride 0x30
    static constexpr uintptr_t APDRV_WRAP_2_20603 = 0x140005EC0;
    static constexpr uintptr_t APDRV_WRAP_3_20603 = 0x140005EF0;
    static constexpr uintptr_t APDRV_WRAP_4_20603 = 0x140005F20;
    static constexpr uintptr_t APDRV_WRAP_5_20603 = 0x140005F50;
    static constexpr uintptr_t APDRV_WRAP_6_20603 = 0x140005F80;

    static constexpr uintptr_t APDRV_INIT_1_20603 = 0x140005870;  // [S] 106 B
    static constexpr uintptr_t APDRV_INIT_2_20603 = 0x1400058E0;
    static constexpr uintptr_t APDRV_INIT_3_20603 = 0x140005950;

    static constexpr uintptr_t APDRV_REG_20603 = 0x14037C870;    // [S] 27 B

    static constexpr uintptr_t MONITOR_CB_20603   = 0x140007960;  // [S]
    static constexpr uintptr_t MONITOR_INIT_20603 = 0x140007DD0;  // [S]

    static constexpr uintptr_t INT_TO_STR_20603      = 0x1400340C0;
    static constexpr uintptr_t GS_VALIDATE_20603     = 0x140A53850;
    static constexpr uintptr_t ALLOC_256_20603       = 0x140A53700;
    static constexpr uintptr_t GET_SINGLETON_20603   = 0x140A97320;
    static constexpr uintptr_t MEMCPY_16_20603       = 0x140ABF400;
};

namespace layerA {
    static constexpr uintptr_t SEND_HELPER_20603 = 0x140034390;  // [V] 2815 B
    static constexpr uintptr_t ENCRYPT_20603     = 0x140034E90;  // 4102 B

    static constexpr uintptr_t MSG_0x16_20603 = 0x140030950;  // [V] opcode 0x16
    static constexpr uintptr_t MSG_0x14_20603 = 0x14002BCC0;
    static constexpr uintptr_t MSG_0x0D_20603 = 0x140032E40;

    static constexpr uintptr_t CANVAS_20603       = 0x14007AB00;  // [V]
    static constexpr uint32_t  SIZE_CANVAS_20603  = 4088;

    static constexpr uintptr_t QUIZ_HANDLER_20603 = 0x1400670D0;  // [V] 9942 B
    static constexpr uintptr_t QUIZ_TEST_XB_20603 = 0x14006919D;
    static constexpr uintptr_t QUIZ_TEST_QN_20603 = 0x14006920B;
};

namespace detours {
    static constexpr uintptr_t PARENT_20603       = 0x140285A10;  // [V] 3891 B
    static constexpr uintptr_t JUMPDIRECT_20603   = 0x1402821B0;  // [V] 571 B
    static constexpr uintptr_t KB32_20603         = 0x1402823F0;  // [V] 688 B
    static constexpr uintptr_t MODULE_RESOLVE_20603 = 0x14028C280; // [S] no .pdata entry

    static constexpr const uint8_t SIG_CHECKER[] = {
        0x40,0x55,0x53,0x56,0x57, 0x41,0x54,0x41,0x56,0x41,0x57,
        0x48,0x8D,0x6C,0x24,0xE9, 0x48,0x81,0xEC,0xB0,0x00,0x00,0x00};

    static constexpr uint32_t CTX_MODULE_TABLE     = 0x4AC10;
    static constexpr uint32_t CTX_MODULE_TABLE_END = 0x4AC18;
    static constexpr uint32_t TABLE_ENTRY_SIZE     = 0x28;
    static constexpr uint32_t TABLE_ID             = 0x00;   // dword
    static constexpr uint32_t TABLE_SELECTOR       = 0x04;   // dword, 0..3
    static constexpr uint32_t TABLE_NAME           = 0x08;   // 32-byte ASCII
    static constexpr uint32_t CTX_ENABLE_FLAG      = 0x466B4;
    static constexpr uint32_t CTX_RUN_COUNTER      = 0x4AC38;
};

namespace imports {
    namespace fltlib {
        static constexpr uintptr_t filter_connect_port_20603 = 0x140373448;
        static constexpr uintptr_t filter_send_message_20603 = 0x14037344E;
        static constexpr uintptr_t filter_get_message_20603  = 0x140373454;
        static constexpr uintptr_t filter_load_20603         = 0x14037345A;
    };

    namespace bcrypt {
        static constexpr uintptr_t open_algorithm_20603 = 0x140373460;
        static constexpr uintptr_t gen_symmetric_20603  = 0x140373478;
        static constexpr uintptr_t gen_key_pair_20603   = 0x14037347E;
        static constexpr uintptr_t encrypt_20603        = 0x140373484;
        static constexpr uintptr_t decrypt_20603        = 0x14037348A;
        static constexpr uintptr_t gen_random_20603     = 0x1403734A8;
    };

    namespace slots {
        static constexpr uintptr_t FilterConnectCommunicationPort = 0x140B1A180;  // [V]
        static constexpr uintptr_t FilterSendMessage              = 0x140B1A168;  // [V]
        static constexpr uintptr_t FilterGetMessage               = 0x140B1A170;
        static constexpr uintptr_t FilterLoad                     = 0x140B1A178;
        static constexpr uintptr_t Process32FirstW                = 0x140B1A388;
        static constexpr uintptr_t Process32NextW                 = 0x140B1A390;
        static constexpr uintptr_t ReadProcessMemory              = 0x140B1A340;
        static constexpr uintptr_t GetLongPathNameW               = 0x140B1A330;
    };

    namespace port {
        static constexpr uint32_t OPCODE_QUERY_SET_MIN  = 0x6;
        static constexpr uint32_t OPCODE_QUERY_SET_MAX  = 0xF;
        static constexpr uint32_t OPCODE_GET_VERSION    = 0x11;
        static constexpr uint32_t OPCODE_SET_STATE_FLAG = 0x13;
        static constexpr uint32_t OPCODE_WHOLE_PROCESS  = 0x14;
        static constexpr uint32_t OPCODE_FORGET_DWM     = 0x16;
    };
};

namespace hookdll {

    static constexpr uintptr_t DLL_BASE   = 0x180000000;
    static constexpr uintptr_t TEXT_START = 0x180001000;
    static constexpr uintptr_t TEXT_END   = 0x18000E9FF;
    static constexpr uintptr_t RDATA_START = 0x18000F000;
    static constexpr uintptr_t RDATA_END   = 0x180018BFF;
    static constexpr uintptr_t DATA_START  = 0x180019000;
    static constexpr uintptr_t DATA_END    = 0x18001AB6F;

    static constexpr uintptr_t EXPORT_DLLMAIN      = 0x180001ED4;
    static constexpr uintptr_t EXPORT_CLDB_DO_1    = 0x180001000;  // ord 1
    static constexpr uintptr_t EXPORT_CLDB_DO_2    = 0x1800010E0;  // ord 2
    static constexpr uintptr_t EXPORT_CLDB_DO_3    = 0x180001110;  // ord 3
    static constexpr uintptr_t EXPORT_CLDB_DO_4    = 0x180001330;  // ord 4

    static constexpr uintptr_t CLDB_SECTION = 0x18001C000;   // [V] RVA 0x1C000
    static constexpr uintptr_t CLDB_LOCKDOWN   = 0x18001C000;
    static constexpr uintptr_t CLDB_PROCTORING = 0x18001C008;
    static constexpr uintptr_t CLDB_EXIT       = 0x18001C010;

    static constexpr uintptr_t IAT_BASE = 0x18000F250;
    static constexpr uintptr_t IAT_UnhookWindowsHookEx = 0x18000F258;
    static constexpr uintptr_t IAT_SetWindowsHookExA    = 0x18000F260;
    static constexpr uintptr_t IAT_SendInput            = 0x18000F268;
    static constexpr uintptr_t IAT_CallNextHookEx       = 0x18000F270;
    static constexpr uintptr_t IAT_GetAsyncKeyState     = 0x18000F278;

    static constexpr uintptr_t HOOK_PROC_KBD_13A0     = 0x1800013A0;
    static constexpr uintptr_t HOOK_PROC_KBD_14A0     = 0x1800014A0;
    static constexpr uintptr_t HOOK_PROC_KBD_16F0     = 0x1800016F0;
    static constexpr uintptr_t HOOK_PROC_KBD_17C0     = 0x1800017C0;
    static constexpr uintptr_t HOOK_PROC_KBD_18E0     = 0x1800018E0;
    static constexpr uintptr_t HOOK_PROC_MSGFILTER    = 0x180001B80;
    static constexpr uintptr_t HOOK_PROC_GETMSG       = 0x1800019E0;
    static constexpr uintptr_t HOOK_PROC_WH_GETMESSAGE_AD = 0x180001AD0;

    static constexpr uintptr_t HOOK_WINDOW_HANDLE  = 0x180019AD0;
    static constexpr uintptr_t HOOK_LAST_SCANCODE   = 0x180019AD8;
    static constexpr uintptr_t HOOK_FLAG_ADC        = 0x180019ADC;
    static constexpr uintptr_t HOOK_FLAG_ADE        = 0x180019AE0;
    static constexpr uintptr_t HOOK_FLAG_AE4        = 0x180019AE4;
    static constexpr uintptr_t HOOK_REFCOUNT        = 0x180019AE8;

    static constexpr uintptr_t ANTI_DEBUG_INIT_DONE       = 0x18000F330;
    static constexpr uintptr_t ANTI_DEBUG_GUARD_DISPATCH  = 0x18000F298;
    static constexpr uintptr_t ANTI_DEBUG_RANDOM_CANARY   = 0x180019040;
    static constexpr uintptr_t ANTI_DEBUG_RANDOM_CANARY2  = 0x180019080;

    static constexpr uintptr_t FUN_180001F14 = 0x180001F14;  // canary generator
    static constexpr uintptr_t FUN_180001FC4 = 0x180001FC4;  // InitializeSListHead
};

} // namespace ldb
