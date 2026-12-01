# Known limitations

ГОСТ Р МЭК 60880-2010, 14.3.3 «Управление конфигурацией инструментальной программы», п. 14.3.3.2
(paraphrase: records of errors and limitations of tool programs are kept for as long as the tool's output can introduce a defect into the final software)

1. The run id replaces `/` in the project name with `.`, so two names differing only in `.` vs `/` yield the same prefix - callers that store runs by name must refuse such a pair.
2. The engine does not check that `name` matches the tree it is handed - that is the caller's check.
3. Only C and C++ are analysed; other languages and generated code in the tree are not seen.
4. Results depend on the tool versions found on the machine, recorded in `logs/versions.txt`.
