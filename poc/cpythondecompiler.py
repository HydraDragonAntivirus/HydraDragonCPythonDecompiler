import sys
import os
import dis

current_dir = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, current_dir)

def analyze_specific_function(code_obj, func_name):
    """Deep analysis of a specific function with detailed explanation"""
    
    print(f"\n{'='*80}")
    print(f"DETAILED ANALYSIS: {func_name}")
    print(f"{'='*80}")
    print(f"File: {code_obj.co_filename}")
    print(f"Line: {code_obj.co_firstlineno}")
    print(f"\nSignature:")
    print(f"  Arguments: {code_obj.co_varnames[:code_obj.co_argcount]}")
    print(f"  All locals: {code_obj.co_varnames}")
    print(f"\nGlobals/attributes referenced:")
    print(f"  {code_obj.co_names}")
    print(f"\nConstants used:")
    for i, const in enumerate(code_obj.co_consts):
        if const is not None and not isinstance(const, type(lambda: None).__code__):
            print(f"  [{i}] {repr(const)}")
    
    print(f"\n{'='*80}")
    print("DISASSEMBLY WITH STACK SIMULATION")
    print('='*80)
    
    instructions = list(dis.get_instructions(code_obj))
    stack = []
    variables = {}
    
    for instr in instructions:
        # Skip optimization hints
        if instr.opname in ['CACHE', 'RESUME', 'PRECALL', 'PUSH_NULL']:
            continue
        
        stack_repr = ' | '.join(str(s) for s in stack[-3:]) if stack else '(empty)'
        print(f"\n{instr.offset:4d}  {instr.opname:20s}  arg={str(instr.argval):30s}")
        print(f"      Stack: [{stack_repr}]")
        
        # Simulate stack operations
        op = instr.opname
        
        if op == 'LOAD_CONST':
            stack.append(f"const:{repr(instr.argval)}")
        elif op == 'LOAD_FAST':
            stack.append(f"var:{instr.argval}")
        elif op == 'STORE_FAST':
            val = stack.pop() if stack else '?'
            variables[instr.argval] = val
            print(f"      ACTION: {instr.argval} = {val}")
        elif op in ['LOAD_GLOBAL', 'LOAD_NAME']:
            stack.append(f"global:{instr.argval}")
        elif op == 'LOAD_ATTR':
            obj = stack.pop() if stack else '?'
            stack.append(f"{obj}.{instr.argval}")
        elif op == 'STORE_ATTR':
            val = stack.pop() if stack else '?'
            obj = stack.pop() if stack else '?'
            print(f"      ACTION: {obj}.{instr.argval} = {val}")
        elif 'CALL' in op:
            nargs = instr.argval if isinstance(instr.argval, int) else 0
            args = [stack.pop() if stack else '?' for _ in range(nargs)]
            func = stack.pop() if stack else '?'
            result = f"call:{func}({','.join(reversed(args))})"
            stack.append(result)
            print(f"      ACTION: {result}")
        elif op == 'BINARY_SUBSCR':
            index = stack.pop() if stack else '?'
            obj = stack.pop() if stack else '?'
            stack.append(f"{obj}[{index}]")
        elif op.startswith('COMPARE'):
            right = stack.pop() if stack else '?'
            left = stack.pop() if stack else '?'
            stack.append(f"({left} {instr.argval} {right})")
        elif op == 'RETURN_VALUE':
            ret = stack.pop() if stack else 'None'
            print(f"      ACTION: return {ret}")
        elif 'JUMP' in op:
            print(f"      ACTION: jump to offset {instr.argval}")
        elif op == 'POP_TOP':
            popped = stack.pop() if stack else '?'
            print(f"      ACTION: discard {popped}")
        elif op.startswith('BINARY_'):
            right = stack.pop() if stack else '?'
            left = stack.pop() if stack else '?'
            stack.append(f"({left} OP {right})")
        elif op == 'BUILD_LIST':
            items = [stack.pop() if stack else '?' for _ in range(instr.argval)]
            stack.append(f"[{','.join(reversed(items))}]")
        elif op == 'GET_ITER':
            obj = stack.pop() if stack else '?'
            stack.append(f"iter({obj})")
        elif op == 'FOR_ITER':
            print(f"      ACTION: for loop iteration")

try:
    import NekoExternaL
    
    print("="*80)
    print("BYTECODE ANALYSIS HELPER")
    print("="*80)
    print("\nThis tool provides detailed analysis of specific functions.")
    print("Choose functions to analyze in detail:\n")
    
    # Show menu of important functions
    important_functions = {
        '1': ('NekoExternaL.lookup_entry', NekoExternaL.NekoExternaL.lookup_entry),
        '2': ('NekoExternaL.get_fvar_container', NekoExternaL.NekoExternaL.get_fvar_container),
        '3': ('NekoExternaL.find_pattern_in_region', NekoExternaL.NekoExternaL.find_pattern_in_region),
        '4': ('NekoExternaL.refresh_roblox_processes', NekoExternaL.NekoExternaL.refresh_roblox_processes),
        '5': ('NekoExternaL.set_fvariables_batch', NekoExternaL.NekoExternaL.set_fvariables_batch),
        '6': ('MemoryReader.read_bytes', NekoExternaL.MemoryReader.read_bytes),
        '7': ('main', NekoExternaL.main),
        '8': ('ALL', 'all'),
    }
    
    for key, (name, _) in important_functions.items():
        print(f"  {key}. {name}")
    
    print("\nFor automated analysis, running ALL functions...\n")
    
    output_file = "BYTECODE_ANALYSIS.txt"
    
    with open(output_file, 'w', encoding='utf-8') as f:
        for key, (name, func) in important_functions.items():
            if name == 'ALL':
                continue
            
            if hasattr(func, '__code__'):
                # Redirect output to file
                import io
                import contextlib
                
                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    analyze_specific_function(func.__code__, name)
                
                content = output.getvalue()
                f.write(content)
                print(f"[+] Analyzed: {name}")
    
    print(f"\n{'='*80}")
    print(f"[+] Detailed analysis saved to: {output_file}")
    print(f"{'='*80}")
    
    # Also create a summary guide
    summary_file = "RECONSTRUCTION_GUIDE.md"
    with open(summary_file, 'w', encoding='utf-8') as f:
        f.write("""# NekoExternaL Malware Reconstruction Guide

## Overview
This is a Roblox FFlags/FVariables modifier that injects into Roblox processes to modify game behavior.

## Key Components

### 1. ProcessCacheEntry (Line 295)
- Stores handle, pid, base address for each Roblox process
- Caches FVar descriptors to avoid re-scanning

### 2. ReadPageCache (Line 172)
- Implements page-aligned memory caching
- Reduces ReadProcessMemory calls
- Methods: get_page(), read(), invalidate_handle()

### 3. MemoryReader (Line 236)
- Low-level memory read/write wrapper
- Methods for reading uint8/16/32/64
- Methods for writing bytes and integers

### 4. FVarDescriptor Classes (Lines 93-157)
- FVarDescriptor: Base class
- FVarDescriptorBool: Boolean flag
- FVarDescriptorInt: Integer flag  
- FVarDescriptorString: String flag
- FVarDescriptorLog: Log level flag

### 5. NekoExternaL Class (Line 304)
Main malware class with these key methods:

#### refresh_roblox_processes() - Line 321
- Uses CreateToolhelp32Snapshot to enumerate processes
- Filters for "RobloxPlayerBeta.exe"
- Opens with PROCESS_ALL_ACCESS
- Caches process handles

#### get_roblox_base() - Line 373
- Enumerates process modules
- Finds base address of RobloxPlayerBeta.exe

#### find_pattern_in_region() - Line 388
- Pattern scanning in process memory
- Used to find FVar container signature

#### get_fvar_container() - Line 428
- Scans for FVar container using pattern
- Returns base address of FVar structure

#### fnv1a_hash() - Line 467
- FNV-1a hash algorithm
- Used for FVar name hashing

#### fix_fvar_name() - Line 477
- Prepends "F" to variable names if needed

#### lookup_entry() - Line 484
**MOST COMPLEX FUNCTION**
- Takes FVar name, computes hash
- Searches hash table for matching entry
- Parses FVar type and RVA
- Returns FVarDescriptor object
- This is the core of the malware

#### set_fvariable_for_all_processes() - Line 626
- Sets a single FVar across all Roblox processes

#### set_fvariables_batch() - Line 653
- Sets multiple FVars at once
- Reads from JSON configuration

#### run_background_mode() - Line 703
- Monitors for new Roblox processes
- Auto-applies FVars when detected

#### run_interactive_mode() - Line 730
- Interactive CLI for manual FVar modification

#### cleanup() - Line 751
- Closes all process handles

## Reconstruction Steps

1. Start with NekoExternaL_RECONSTRUCTED.py for bytecode reference
2. Use BYTECODE_ANALYSIS.txt for detailed instruction-by-instruction analysis
3. Cross-reference with IDA's .c decompilation if available
4. Key areas to focus on:
   - lookup_entry(): The hash table walking logic
   - find_pattern_in_region(): Pattern matching
   - Memory reading/writing logic

## Variables to Understand

From bytecode analysis, key variables in lookup_entry():
- Container base address
- Hash value
- Bucket index  
- Entry pointer
- Name pointer
- Type flags
- RVA offset

## Next Steps

See BYTECODE_ANALYSIS.txt for instruction-level details of each function.
""")
    
    print(f"[+] Reconstruction guide saved to: {summary_file}")
    
    print("\n[*] Files created:")
    print(f"  1. NekoExternaL_RECONSTRUCTED.py - Full bytecode (151KB)")
    print(f"  2. {output_file} - Detailed analysis")
    print(f"  3. {summary_file} - Reconstruction guide")
    
    print("\n[*] To fully reconstruct the source:")
    print("  1. Read the reconstruction guide")
    print("  2. Use bytecode analysis for logic flow")
    print("  3. Match variable names and operations")
    print("  4. Write clean Python based on the patterns")

except Exception as e:
    print(f"[!] Error: {e}")
    import traceback
    traceback.print_exc()
