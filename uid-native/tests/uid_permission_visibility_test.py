"""Run the production UID permission visibility policy on the host JVM."""
from pathlib import Path
import os
import subprocess
import time

source = Path(__file__).resolve().parents[2]
fixture = source.parent / 'evidence' / ('uid-permission-' + str(time.time_ns()))
fixture.mkdir(parents=True)
policy = source / 'zygote/src/main/java/org/frknkrc44/hma_oss/zygote/hook/UidPermissionVisibility.kt'
main = fixture / 'Main.kt'
main.write_text('''package org.frknkrc44.hma_oss.zygote.hook
fun main() {
    var visibleCalls = 0
    var scopeCalls = 0
    fun deny(caller: Int = 10001, target: Int? = 10002, enabled: Boolean = true,
             revision: Int = 3, visible: Boolean = false, scoped: Boolean = true): Boolean =
        UidPermissionVisibility.shouldDeny(caller, target, enabled, revision,
            { visibleCalls++; visible }, { scopeCalls++; scoped })
    check(deny())
    check(!deny(visible = true))
    check(!deny(scoped = false))
    check(!deny(enabled = false))
    check(!deny(revision = 2))
    check(!deny(target = 10001))
    check(!deny(target = null))
    check(!deny(caller = 1000))
    check(!deny(target = 1000))
    check(!deny(target = 110002))
    check(deny(caller = 110001, target = 110002))
    val before = visibleCalls to scopeCalls
    check(!deny(enabled = false))
    check(before == visibleCalls to scopeCalls)
    println("PASS 12 UID permission policy scenarios (host JVM)")
}
''', encoding='utf-8')
cache = Path.home() / '.gradle/caches/modules-2/files-2.1'
compiler = next((cache / 'org.jetbrains.kotlin/kotlin-compiler-embeddable/2.4.21').rglob('*.jar'))
stdlib = next((cache / 'org.jetbrains.kotlin/kotlin-stdlib/2.4.21').rglob('*.jar'))
deps = [compiler, stdlib]
for rel in ['org.jetbrains.kotlin/kotlin-script-runtime/2.4.21', 'org.jetbrains.kotlin/kotlin-reflect/1.6.10',
            'org.jetbrains/annotations', 'org.jetbrains.kotlinx/kotlinx-coroutines-core-jvm']:
    candidates = list((cache / rel).rglob('*.jar'))
    if candidates:
        deps.append(candidates[-1])
java = Path('C:/Users/PS/Documents/Playground/XHS_Downloader_Android/jdk-21/jdk-21.0.12.1+1/bin/java.exe')
classes = fixture / 'classes'
subprocess.run([str(java), '-cp', os.pathsep.join(map(str, deps)),
    'org.jetbrains.kotlin.cli.jvm.K2JVMCompiler', '-no-stdlib', '-no-reflect',
    '-classpath', str(stdlib), '-d', str(classes), str(policy), str(main)], check=True)
subprocess.run([str(java), '-cp', os.pathsep.join(map(str, [classes, stdlib])),
    'org.frknkrc44.hma_oss.zygote.hook.MainKt'], check=True)
