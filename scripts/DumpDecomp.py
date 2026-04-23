# Ghidra post-script. Dumps every function's decompilation to a JSON file.
# Invoked by GhidraAdapter via analyzeHeadless.
# Arg: output json path.
# @category Somnus
# @runtime Jython

import json

from ghidra.app.decompiler import DecompInterface
from ghidra.util.task import ConsoleTaskMonitor


def main():
    args = getScriptArgs()
    if len(args) < 1:
        print("DumpDecomp: missing output path")
        return
    out_path = args[0]

    decomp = DecompInterface()
    decomp.openProgram(currentProgram)
    monitor = ConsoleTaskMonitor()

    functions = []
    fm = currentProgram.getFunctionManager()
    for fn in fm.getFunctions(True):
        res = decomp.decompileFunction(fn, 60, monitor)
        code = res.getDecompiledFunction().getC() if res and res.decompileCompleted() else ""
        functions.append({
            "name": fn.getName(),
            "address": "0x%x" % fn.getEntryPoint().getOffset(),
            "signature": str(fn.getSignature()),
            "size": fn.getBody().getNumAddresses(),
            "code": code,
        })

    with open(out_path, "w") as f:
        json.dump({"functions": functions}, f)


main()
