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
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.util.task.ConsoleTaskMonitor;

import java.io.FileWriter;
import java.io.PrintWriter;
import java.util.LinkedHashSet;
import java.util.Set;

public class DecompileAllExports extends GhidraScript {

    // Names of functions whose CALLERS we want to pull in, even if the
    // caller itself has a generic FUN_xxxx name (this is how we find the
    // real z1/z2/z4/z5/z8 native implementations, which are registered
    // dynamically via RegisterNatives and so have no Java_-style export name).
    private static final String[] SEED_NAMES = {
        "uECC_verify", "uECC_sign", "uECC_sign_deterministic", "uECC_sign_with_k",
        "uECC_compute_public_key", "uECC_shared_secret", "uECC_valid_public_key",
        "sha256_init", "sha256_update", "sha256_final", "sha256_transform",
        "hmac_sha256", "secure_compare", "xor_string",
        "verifyAppSignature", "verifyAppSignatureDirect"
    };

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
        ReferenceManager refMgr = currentProgram.getReferenceManager();

        Set<Function> targets = new LinkedHashSet<>();

        // 1) All exported entry points
        for (Address addr : currentProgram.getSymbolTable().getExternalEntryPointIterator()) {
            Function f = fm.getFunctionAt(addr);
            if (f != null) targets.add(f);
        }

        // 2) All functions with meaningful/JNI-ish names
        for (Function f : fm.getFunctions(true)) {
            String name = f.getName();
            if (name.startsWith("Java_") || name.contains("z1") || name.contains("z2")
                    || name.contains("z4") || name.contains("z5") || name.contains("z8")) {
                targets.add(f);
            }
        }

        // 3) Seed functions themselves, PLUS every caller of each seed function
        //    (this is how we reach the anonymous FUN_xxxx that implement the
        //    actual native z1/z2/z4/z5/z8 logic).
        for (Function f : fm.getFunctions(true)) {
            for (String seed : SEED_NAMES) {
                if (f.getName().equals(seed)) {
                    targets.add(f);
                    Address entry = f.getEntryPoint();
                    ReferenceIterator refs = refMgr.getReferencesTo(entry);
                    while (refs.hasNext()) {
                        Reference r = refs.next();
                        Function caller = fm.getFunctionContaining(r.getFromAddress());
                        if (caller != null) {
                            targets.add(caller);
                            // also grab callers-of-callers one level up, in case
                            // z2/z8 dispatch through one extra helper layer
                            ReferenceIterator refs2 = refMgr.getReferencesTo(caller.getEntryPoint());
                            while (refs2.hasNext()) {
                                Reference r2 = refs2.next();
                                Function caller2 = fm.getFunctionContaining(r2.getFromAddress());
                                if (caller2 != null) targets.add(caller2);
                            }
                        }
                    }
                }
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
