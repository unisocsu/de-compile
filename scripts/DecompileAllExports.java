// Ghidra headless post-script.
// Decompiles every exported function (and anything with a JNI-style name)
// in the loaded binary, writing readable C-like pseudocode to the output file
// passed as the script argument (getScriptArgs()[0]).
//
// Usage (from analyzeHeadless):
//   -postScript DecompileAllExports.java <output_path>

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.util.task.ConsoleTaskMonitor;

import java.io.FileWriter;
import java.io.PrintWriter;
import java.util.LinkedHashSet;
import java.util.Set;

public class DecompileAllExports extends GhidraScript {

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 1) {
            printerr("Usage: -postScript DecompileAllExports.java <output_path>");
            return;
        }
        String outputPath = args[0];

        DecompInterface decomp = new DecompInterface();
        decomp.openProgram(currentProgram);
        decomp.setSimplificationStyle("decompile");

        FunctionManager fm = currentProgram.getFunctionManager();
        SymbolTable symTable = currentProgram.getSymbolTable();

        // Collect: all exported symbols + all functions whose name looks
        // like a JNI export (Java_...) or matches common patterns, plus
        // literally every function as a fallback so nothing is missed.
        Set<Function> targets = new LinkedHashSet<>();

        for (Symbol s : symTable.getExternalEntryPointIterator()) {
            Function f = fm.getFunctionAt(s.getAddress());
            if (f != null) targets.add(f);
        }

        for (Function f : fm.getFunctions(true)) {
            String name = f.getName();
            if (name.startsWith("Java_") || name.contains("z1") || name.contains("z2")
                    || name.contains("z4") || name.contains("z5") || name.contains("z8")) {
                targets.add(f);
            }
        }

        // Fallback: if for some reason nothing matched, decompile everything
        // (bounded to avoid absurd runtime on huge binaries).
        if (targets.isEmpty()) {
            int count = 0;
            for (Function f : fm.getFunctions(true)) {
                targets.add(f);
                count++;
                if (count > 2000) break;
            }
        }

        try (PrintWriter out = new PrintWriter(new FileWriter(outputPath))) {
            out.println("// Decompiled by Ghidra headless — " + targets.size() + " functions");
            out.println("// Binary: " + currentProgram.getExecutablePath());
            out.println();

            for (Function f : targets) {
                out.println("// ==================================================");
                out.println("// Function: " + f.getName() + "  @ " + f.getEntryPoint());
                out.println("// ==================================================");
                DecompileResults res = decomp.decompileFunction(f, 60, new ConsoleTaskMonitor());
                if (res != null && res.decompileCompleted()) {
                    out.println(res.getDecompiledFunction().getC());
                } else {
                    out.println("// [decompile failed: " +
                        (res != null ? res.getErrorMessage() : "unknown error") + "]");
                }
                out.println();
            }
        }

        decomp.dispose();
        println("Decompile complete: " + targets.size() + " functions written to " + outputPath);
    }
}
