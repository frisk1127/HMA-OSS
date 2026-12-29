#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <sys/ioctl.h>
#include <vector>

#include "../runtime/uid_notification.hpp"
#include "../runtime/uid_listener_compat.hpp"
#include "../runtime/uid_policy_budget.hpp"

namespace {

void require(bool ok, const char* msg) {
    if (!ok) {
        fprintf(stderr, "FAIL: %s\n", msg);
        std::exit(1);
    }
}

uint32_t eval_bpf(const std::vector<sock_filter>& prog, const seccomp_data& data) {
    uint32_t a = 0, x = 0, mem[BPF_MEMWORDS]{};
    for (size_t pc = 0; pc < prog.size(); ++pc) {
        const auto& op = prog[pc];
        const uint32_t v = BPF_SRC(op.code) == BPF_X ? x : op.k;
        switch (BPF_CLASS(op.code)) {
            case BPF_LD:
            case BPF_LDX: {
                uint32_t val = 0;
                if (BPF_MODE(op.code) == BPF_IMM) val = op.k;
                else if (BPF_MODE(op.code) == BPF_LEN) val = sizeof(data);
                else if (BPF_MODE(op.code) == BPF_MEM) {
                    require(op.k < BPF_MEMWORDS, "BPF_MEM bounds");
                    val = mem[op.k];
                } else if (BPF_MODE(op.code) == BPF_ABS && BPF_SIZE(op.code) == BPF_W) {
                    require(op.k <= sizeof(data) - 4, "BPF_ABS bounds");
                    memcpy(&val, reinterpret_cast<const char*>(&data) + op.k, 4);
                } else {
                    require(false, "unsupported BPF_LD");
                }
                if (BPF_CLASS(op.code) == BPF_LD) a = val;
                else x = val;
                break;
            }
            case BPF_ST:
                require(op.k < BPF_MEMWORDS, "BPF_ST bounds");
                mem[op.k] = a;
                break;
            case BPF_STX:
                require(op.k < BPF_MEMWORDS, "BPF_STX bounds");
                mem[op.k] = x;
                break;
            case BPF_ALU:
                switch (BPF_OP(op.code)) {
                    case BPF_ADD: a += v; break;
                    case BPF_SUB: a -= v; break;
                    case BPF_MUL: a *= v; break;
                    case BPF_OR: a |= v; break;
                    case BPF_AND: a &= v; break;
                    case BPF_XOR: a ^= v; break;
                    case BPF_LSH: a = v < 32 ? (a << v) : 0; break;
                    case BPF_RSH: a = v < 32 ? (a >> v) : 0; break;
                    default: require(false, "unsupported BPF_ALU");
                }
                break;
            case BPF_JMP: {
                size_t skip = 0;
                switch (BPF_OP(op.code)) {
                    case BPF_JA: skip = op.k; break;
                    case BPF_JEQ: skip = (a == v) ? op.jt : op.jf; break;
                    case BPF_JGT: skip = (a > v) ? op.jt : op.jf; break;
                    case BPF_JGE: skip = (a >= v) ? op.jt : op.jf; break;
                    case BPF_JSET: skip = (a & v) ? op.jt : op.jf; break;
                    default: require(false, "unsupported BPF_JMP");
                }
                require(skip < prog.size() - pc, "BPF_JMP out of range");
                pc += skip;
                break;
            }
            case BPF_RET:
                return BPF_RVAL(op.code) == BPF_A ? a : op.k;
            case BPF_MISC:
                if (BPF_MISCOP(op.code) == BPF_TAX) x = a;
                else if (BPF_MISCOP(op.code) == BPF_TXA) a = x;
                else require(false, "unsupported BPF_MISC");
                break;
            default:
                require(false, "unsupported BPF_CLASS");
        }
    }
    require(false, "fell off end of BPF program");
    return 0;
}

// Builds a synthetic Android-like dual-arch app seccomp filter with a realistic
// ARM32 compatibility tree so merge_with_budget exercises compaction and padding.
std::vector<sock_filter> make_synthetic_android_policy() {
    std::vector<sock_filter> p;
    p.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, arch)));
    p.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_AARCH64, 2, 0));
    p.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_ARM, 0, 0)); // jt patched below
    p.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP));

    // AArch64 section (starting at idx 4): allow syscalls < 460 except 200
    p.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, nr)));
    p.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 200, 1, 0));
    p.push_back(BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 460, 0, 1));
    p.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP));
    p.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));

    const size_t arm_start = p.size();
    p[2].jt = static_cast<uint8_t>(arm_start - 3);

    // ARM32 compat tree: mirrors AOSP seccomp_policy.cpp range/allow checks
    p.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, nr)));
    const int kRangeCount = 45;
    for (int i = 0; i < kRangeCount; ++i) {
        const uint32_t lo = static_cast<uint32_t>(i * 6 + 1);
        const uint32_t hi = lo + 3;
        p.push_back(BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, lo, 0, 2));
        p.push_back(BPF_JUMP(BPF_JMP | BPF_JGT | BPF_K, hi, 1, 0));
        p.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
    }
    p.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP));
    return p;
}

void test_notification_rule_all_four_syscalls() {
#if defined(__aarch64__)
    constexpr uint32_t kNativeArch = AUDIT_ARCH_AARCH64;
    constexpr uint32_t kOtherArch = AUDIT_ARCH_X86_64;
#else
    constexpr uint32_t kNativeArch = AUDIT_ARCH_X86_64;
    constexpr uint32_t kOtherArch = AUDIT_ARCH_AARCH64;
#endif
    std::vector<uint32_t> hidden(hma_uid::notification::kMaxHiddenUids);
    for (size_t i = 0; i < hidden.size(); ++i) hidden[i] = 10000u + static_cast<uint32_t>(i);
    auto prog = hma_uid::notification::rule(hidden);

    auto run = [&](uint32_t arch, uint32_t nr, uint64_t a0, uint64_t a1 = 10011) {
        seccomp_data d{};
        d.arch = arch;
        d.nr = static_cast<int>(nr);
        d.args[0] = a0;
        d.args[1] = a1;
        return eval_bpf(prog, d);
    };

    // Wrong arch must always ALLOW
    require(run(kOtherArch, __NR_getpriority, PRIO_USER) == SECCOMP_RET_ALLOW, "wrong arch getpriority");
    require(run(kOtherArch, __NR_ioprio_get, hma_uid::notification::kIoprioWhoUser) == SECCOMP_RET_ALLOW, "wrong arch ioprio_get");

    // All 4 UID-scope priority/ioprio syscalls must trigger USER_NOTIF
    require(run(kNativeArch, __NR_getpriority, PRIO_USER) == SECCOMP_RET_USER_NOTIF, "getpriority PRIO_USER");
    require(run(kNativeArch, __NR_setpriority, PRIO_USER) == SECCOMP_RET_USER_NOTIF, "setpriority PRIO_USER");
    require(run(kNativeArch, __NR_ioprio_get, hma_uid::notification::kIoprioWhoUser) == SECCOMP_RET_USER_NOTIF, "ioprio_get WHO_USER");
    require(run(kNativeArch, __NR_ioprio_set, hma_uid::notification::kIoprioWhoUser) == SECCOMP_RET_USER_NOTIF, "ioprio_set WHO_USER");

    // Non-user scopes must stay fast-path ALLOW in kernel
    require(run(kNativeArch, __NR_getpriority, PRIO_PROCESS) == SECCOMP_RET_ALLOW, "getpriority PRIO_PROCESS");
    require(run(kNativeArch, __NR_getpriority, PRIO_PGRP) == SECCOMP_RET_ALLOW, "getpriority PRIO_PGRP");
    require(run(kNativeArch, __NR_setpriority, PRIO_PROCESS) == SECCOMP_RET_ALLOW, "setpriority PRIO_PROCESS");
    require(run(kNativeArch, __NR_ioprio_get, 1) == SECCOMP_RET_ALLOW, "ioprio_get WHO_PROCESS");
    require(run(kNativeArch, __NR_ioprio_get, 2) == SECCOMP_RET_ALLOW, "ioprio_get WHO_PGRP");
    require(run(kNativeArch, __NR_ioprio_set, 1) == SECCOMP_RET_ALLOW, "ioprio_set WHO_PROCESS");

    // Process/seccomp lifecycle syscalls
    require(run(kNativeArch, __NR_clone, 0) == SECCOMP_RET_USER_NOTIF, "clone");
    require(run(kNativeArch, __NR_clone3, 0) == SECCOMP_RET_USER_NOTIF, "clone3");
    require(run(kNativeArch, __NR_seccomp, 0) == SECCOMP_RET_USER_NOTIF, "seccomp");
    require(run(kNativeArch, __NR_prctl, PR_SET_SECCOMP) == SECCOMP_RET_USER_NOTIF, "prctl PR_SET_SECCOMP");
    require(run(kNativeArch, __NR_prctl, PR_GET_DUMPABLE) == SECCOMP_RET_ALLOW, "prctl other");

    // Notification ioctls vs normal ioctls
    require(run(kNativeArch, __NR_ioctl, 3, SECCOMP_IOCTL_NOTIF_RECV) == SECCOMP_RET_USER_NOTIF, "ioctl NOTIF_RECV");
    require(run(kNativeArch, __NR_ioctl, 3, SECCOMP_IOCTL_NOTIF_SEND) == SECCOMP_RET_USER_NOTIF, "ioctl NOTIF_SEND");
    require(run(kNativeArch, __NR_ioctl, 3, SECCOMP_IOCTL_NOTIF_ID_VALID) == SECCOMP_RET_USER_NOTIF, "ioctl NOTIF_ID_VALID");
    require(run(kNativeArch, __NR_ioctl, 3, SECCOMP_IOCTL_NOTIF_ADDFD) == SECCOMP_RET_USER_NOTIF, "ioctl NOTIF_ADDFD");
    require(run(kNativeArch, __NR_ioctl, 3, FIONREAD) == SECCOMP_RET_ALLOW, "ioctl FIONREAD");

    // Unrelated syscalls must ALLOW
    require(run(kNativeArch, __NR_getpid, 0) == SECCOMP_RET_ALLOW, "getpid");
    require(run(kNativeArch, __NR_read, 0) == SECCOMP_RET_ALLOW, "read");
}

void test_merge_with_budget_arm64() {
    auto original = make_synthetic_android_policy();
    sock_fprog orig_prog{static_cast<unsigned short>(original.size()), original.data()};

    auto rule = hma_uid::notification::rule({10011, 10022});
    // Normalize rule to AArch64 syscall numbers so test works identically on x86_64 CI and ARM64 device
    rule[1].k = AUDIT_ARCH_AARCH64;
    rule[4].k = 220;  // clone
    rule[5].k = 435;  // clone3
    rule[6].k = 277;  // seccomp
    rule[7].k = 167;  // prctl
    rule[13].k = 29;  // ioctl
    rule[22].k = 141; // getpriority
    rule[23].k = 140; // setpriority
    rule[26].k = 31;  // ioprio_get
    rule[27].k = 30;  // ioprio_set

    std::vector<sock_filter> merged;
    require(uid_filter::detail::merge_with_budget(orig_prog, rule, merged), "merge_with_budget succeeded");
    require(merged.size() == original.size(), "cBPF length preserved exactly");
    require(uid_filter::detail::converted_size(merged) == uid_filter::detail::converted_size(original),
            "converted instruction budget preserved exactly");

    for (uint32_t nr = 0; nr < 500; ++nr) {
        for (uint64_t a0 : {uint64_t(0), uint64_t(PRIO_PROCESS), uint64_t(PRIO_USER), uint64_t(hma_uid::notification::kIoprioWhoUser), uint64_t(PR_SET_SECCOMP)}) {
            seccomp_data d{};
            d.arch = AUDIT_ARCH_AARCH64;
            d.nr = static_cast<int>(nr);
            d.args[0] = a0;
            d.args[1] = 10011;
            uint32_t before = eval_bpf(original, d);
            uint32_t expected = before;
            if (before == SECCOMP_RET_ALLOW &&
                (nr == 220 || nr == 435 || nr == 277 ||
                 (nr == 167 && a0 == PR_SET_SECCOMP) ||
                 ((nr == 141 || nr == 140) && a0 == PRIO_USER) ||
                 ((nr == 31 || nr == 30) && a0 == hma_uid::notification::kIoprioWhoUser))) {
                expected = SECCOMP_RET_USER_NOTIF;
            }
            require(eval_bpf(merged, d) == expected, "merged AArch64 behavior exact match");
        }
        seccomp_data arm_d{};
        arm_d.arch = AUDIT_ARCH_ARM;
        arm_d.nr = static_cast<int>(nr);
        require(eval_bpf(merged, arm_d) == eval_bpf(original, arm_d), "merged ARM32 compat exact match");
    }
}

void test_compatible_listener_programs() {
#if defined(__aarch64__)
    constexpr uint32_t kArch = AUDIT_ARCH_AARCH64;
#else
    constexpr uint32_t kArch = AUDIT_ARCH_X86_64;
#endif
    auto make_listener = [](uint32_t arch, uint32_t nr, uint32_t which) {
        return std::vector<sock_filter>{
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, arch)),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, arch, 0, 5),
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, nr)),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, nr, 0, 3),
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, args[0])),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, which, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        };
    };
    require(hma_uid::notification::compatible_listener_program(make_listener(kArch, __NR_getpriority, PRIO_USER)), "compat getpriority");
    require(hma_uid::notification::compatible_listener_program(make_listener(kArch, __NR_setpriority, PRIO_USER)), "compat setpriority");
    require(hma_uid::notification::compatible_listener_program(make_listener(kArch, __NR_ioprio_get, hma_uid::notification::kIoprioWhoUser)), "compat ioprio_get");
    require(hma_uid::notification::compatible_listener_program(make_listener(kArch, __NR_ioprio_set, hma_uid::notification::kIoprioWhoUser)), "compat ioprio_set");
    require(!hma_uid::notification::compatible_listener_program(make_listener(kArch, __NR_getpriority, hma_uid::notification::kIoprioWhoUser)), "reject mismatched getpriority+WHO_USER");
    require(!hma_uid::notification::compatible_listener_program(make_listener(kArch, __NR_ioprio_get, PRIO_USER)), "reject mismatched ioprio_get+PRIO_USER");
    require(!hma_uid::notification::compatible_listener_program(make_listener(kArch, __NR_getpid, PRIO_USER)), "reject unrelated syscall");
}

void test_static_priority_rule_all_four_syscalls() {
    auto verify_rule = [](const std::vector<uint32_t>& input_uids, const std::vector<uint32_t>& probe_uids) {
        auto prog = hma_uid::make_priority_rule(input_uids, AUDIT_ARCH_AARCH64, 141, 140, 31, 30);
        auto run = [&](uint32_t arch, uint32_t nr, uint64_t a0, uint64_t a1) {
            seccomp_data d{};
            d.arch = arch;
            d.nr = static_cast<int>(nr);
            d.args[0] = a0;
            d.args[1] = a1;
            return eval_bpf(prog, d);
        };
        auto is_hidden = [&](uint32_t uid) {
            return std::find(input_uids.begin(), input_uids.end(), uid) != input_uids.end();
        };

        for (uint32_t uid : probe_uids) {
            const uint32_t expect = is_hidden(uid) ? (SECCOMP_RET_ERRNO | ESRCH) : SECCOMP_RET_ALLOW;
            require(run(AUDIT_ARCH_AARCH64, 141, PRIO_USER, uid) == expect, "static getpriority PRIO_USER");
            require(run(AUDIT_ARCH_AARCH64, 140, PRIO_USER, uid) == expect, "static setpriority PRIO_USER");
            require(run(AUDIT_ARCH_AARCH64, 31, hma_uid::notification::kIoprioWhoUser, uid) == expect, "static ioprio_get WHO_USER");
            require(run(AUDIT_ARCH_AARCH64, 30, hma_uid::notification::kIoprioWhoUser, uid) == expect, "static ioprio_set WHO_USER");

            // Non-user scopes and wrong arch must always ALLOW
            require(run(AUDIT_ARCH_AARCH64, 141, PRIO_PROCESS, uid) == SECCOMP_RET_ALLOW, "static getpriority PRIO_PROCESS");
            require(run(AUDIT_ARCH_AARCH64, 140, PRIO_PGRP, uid) == SECCOMP_RET_ALLOW, "static setpriority PRIO_PGRP");
            require(run(AUDIT_ARCH_AARCH64, 31, 1, uid) == SECCOMP_RET_ALLOW, "static ioprio_get WHO_PROCESS");
            require(run(AUDIT_ARCH_AARCH64, 30, 2, uid) == SECCOMP_RET_ALLOW, "static ioprio_set WHO_PGRP");
            require(run(AUDIT_ARCH_X86_64, 141, PRIO_USER, uid) == SECCOMP_RET_ALLOW, "static wrong arch");
            require(run(AUDIT_ARCH_AARCH64, 172, PRIO_USER, uid) == SECCOMP_RET_ALLOW, "static unrelated nr");
        }
        return prog;
    };

    // Linear mode (small list with duplicate & unsorted entries)
    verify_rule({10494, 10011, 10494}, {0, 1000, 10010, 10011, 10012, 10493, 10494, 10495, 19999});

    // Bitmap mode (realistic dense 61-UID list across 11 buckets)
    std::vector<uint32_t> dense;
    for (uint32_t u = 10290; u <= 10520; u += 4) dense.push_back(u);
    std::vector<uint32_t> probes = {0, 1000, 10289, 10290, 10291, 10294, 10494, 10518, 10520, 10521, 19999};
    auto bitmap_prog = verify_rule(dense, probes);

    // Verify merge_with_budget preserves exact cBPF length and converted cost
    auto original = make_synthetic_android_policy();
    sock_fprog orig_prog{static_cast<unsigned short>(original.size()), original.data()};
    std::vector<sock_filter> merged;
    require(uid_filter::detail::merge_with_budget(orig_prog, bitmap_prog, merged), "static bitmap merge_with_budget succeeded");
    require(merged.size() == original.size(), "static merged cBPF length preserved");
    require(uid_filter::detail::converted_size(merged) == uid_filter::detail::converted_size(original),
            "static merged converted cost preserved");

    for (uint32_t uid : probes) {
        const bool hid = std::find(dense.begin(), dense.end(), uid) != dense.end();
        const uint32_t expect = hid ? (SECCOMP_RET_ERRNO | ESRCH) : SECCOMP_RET_ALLOW;
        for (auto [nr, which] : std::vector<std::pair<int, uint64_t>>{
                {141, PRIO_USER}, {140, PRIO_USER},
                {31, hma_uid::notification::kIoprioWhoUser}, {30, hma_uid::notification::kIoprioWhoUser}}) {
            seccomp_data d{};
            d.arch = AUDIT_ARCH_AARCH64;
            d.nr = nr;
            d.args[0] = which;
            d.args[1] = uid;
            require(eval_bpf(merged, d) == expect, "static merged behavior exact match");
        }
    }
}

void test_helper_predicates() {
    require(hma_uid::notification::kMaxHiddenUids == 512, "max hidden UIDs is 512");
    seccomp_data d{};
    d.nr = __NR_getpriority; d.args[0] = PRIO_USER;
    require(hma_uid::notification::is_uid_priority_call(d), "pred getpriority PRIO_USER");
    d.nr = __NR_setpriority; d.args[0] = PRIO_USER;
    require(hma_uid::notification::is_uid_priority_call(d), "pred setpriority PRIO_USER");
    d.nr = __NR_ioprio_get; d.args[0] = hma_uid::notification::kIoprioWhoUser;
    require(hma_uid::notification::is_uid_priority_call(d), "pred ioprio_get WHO_USER");
    d.nr = __NR_ioprio_set; d.args[0] = hma_uid::notification::kIoprioWhoUser;
    require(hma_uid::notification::is_uid_priority_call(d), "pred ioprio_set WHO_USER");
    d.nr = __NR_ioprio_get; d.args[0] = 1;
    require(!hma_uid::notification::is_uid_priority_call(d), "pred ioprio_get WHO_PROCESS rejected");
    d.nr = __NR_getpriority; d.args[0] = PRIO_PROCESS;
    require(!hma_uid::notification::is_uid_priority_call(d), "pred getpriority PRIO_PROCESS rejected");
}

} // namespace

int main() {
    test_notification_rule_all_four_syscalls();
    test_merge_with_budget_arm64();
    test_compatible_listener_programs();
    test_static_priority_rule_all_four_syscalls();
    test_helper_predicates();
    puts("PASS uid_filter_extended_test: static in-kernel cBPF + 4-syscall fallback, budget compaction, nested listener compat, 512-UID limit");
    return 0;
}
