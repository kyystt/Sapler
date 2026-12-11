#include <errno.h>
#include <stdint.h>
#include <stdlib.h>

#include "dynamic.h"
#include "isa.h"
#include "portio.h"
#include "sv.h"

const char *path = "not provided";
const char *out_path = "a.out";

#define FAILURE(file_path, err_line_num, err_line_col, err_line, ...)          \
    do {                                                                       \
        fprintf(stderr, "[error]: ");                                          \
        fprintf(stderr, __VA_ARGS__);                                          \
        fprintf(stderr, "\n%s:%zu:%zu\n", file_path, err_line_num,             \
                err_line_col);                                                 \
        fprintf(stderr, " -> " SV_FMT "\n", SV_ARGS(err_line));                \
        fprintf(stderr, "%*c", (int)err_line_col + 4, '^');                    \
        fprintf(stderr, "\n");                                                 \
        exit(EXIT_FAILURE);                                                    \
    } while (0)

typedef enum { SYMBOL_ADDR, SYMBOL_CONSTANT } SymbolKind;

typedef struct {
    StringView name;
    SymbolKind kind;
    union {
        long value;
        uint16_t addr;
    };
} Symbol;

typedef struct {
    Symbol *items;
    size_t count;
    size_t capacity;
} SymbolTable;

int symbol_contains(const SymbolTable *symtab, const StringView name)
{
    for (size_t i = 0; i < symtab->count; ++i) {
        if (sv_eq_ignore_case(symtab->items[i].name, name)) {
            return 1;
        }
    }

    return 0;
}

const Symbol *symbol_find(const SymbolTable *symtab, const StringView name)
{
    for (size_t i = 0; i < symtab->count; ++i) {
        if (sv_eq_ignore_case(symtab->items[i].name, name)) {
            return &symtab->items[i];
        }
    }

    return 0;
}

static inline void print_usage(void)
{
    fprintf(stderr, "usage: ./sapler <input file> [o] [<output file>]\n");
}

AddressingFlags check_instr_addr_mode(const StringView instruction,
                                      const StringView operand)
{
    if (sv_eq_cstr_ignore_case(instruction, "NOP") ||
        sv_eq_cstr_ignore_case(instruction, "HLT")) {
        if (operand.count != 0)
            return ERR_INVALID;

        return MODE_NO_OPERAND;
    }

    if (operand.count == 0)
        return ERR_NO_OPERAND;

    switch (operand.data[0]) {
    case '@':
        return MODE_IDIR;
        break;
    case '#':
        if (sv_eq_cstr_ignore_case(instruction, "LDS"))
            return MODE_IMM16;
        else
            return MODE_IMM;
        break;
    default:
        return MODE_DIR;
        break;
    }
}

static const char *get_addr_mode_name(AddressingFlags addr)
{
    switch (addr) {
    case MODE_IDIR:
        return "Indirect";
    case MODE_DIR:
        return "Direct";
    case MODE_IMM:
        return "Immediate";
    case MODE_IMM16:
        return "Immediate 16 bits";
    default:
        return "No operands";
    }
}

typedef enum { OK = 0, ERRBASE, ERRVAL } parse_err;

parse_err parse_number(StringView *operand, long *val)
{
    char l = operand->data[operand->count - 1];

    int base;
    if (isdigit(l)) {
        base = 10;
    } else {
        if (l == 'b') {
            base = 2;
        } else if (l == 'h') {
            base = 16;
        } else {
            return ERRBASE;
        }
        sv_chop_right(operand, 1);
    }

    char *cstr = sv_to_cstr(operand);

    char *end;
    errno = 0;
    *val = strtol(cstr, &end, base);

    if (end == cstr || *end != '\0' || errno == ERANGE) {
        free(cstr);
        return ERRVAL;
    }

    free(cstr);
    return OK;
}

int is_valid(StringView symbol)
{
    if (symbol.count == 0 ||
        (!isalpha(symbol.data[0]) && symbol.data[0] != '_'))
        return 0;

    for (size_t i = 1; i < symbol.count; ++i) {
        char c = symbol.data[i];

        if (!isalnum(c) && c != '_')
            return 0;
    }

    return 1;
}

int has_label(StringView line)
{
    StringView first_keyword = sv_chop_by_type(&line, isspace);
    size_t keyword_count = first_keyword.count;

    if (sv_chop_by_delim(&first_keyword, ':').count == keyword_count)
        return 0;

    return 1;
}

static long parse_directive_value(StringView line, size_t line_num,
                                  StringView raw_line)
{
    sv_trim_left(&line);
    StringView operand = sv_next_token(&line);

    size_t line_col = operand.data - raw_line.data + 1;

    if (operand.count == 0)
        FAILURE(path, line_num, line_col, raw_line, "Missing operand");

    if (line.count != 0) {
        sv_trim_left(&line);
        line_col = line.data - raw_line.data + 1;
        FAILURE(path, line_num, line_col, raw_line, "Unknown field");
    }

    long val;
    parse_err rc = parse_number(&operand, &val);

    if (rc == ERRBASE)
        FAILURE(path, line_num, line_col, raw_line, "invalid base");

    if (rc != OK)
        FAILURE(path, line_num, line_col, raw_line, "invalid value");

    if (val < 0)
        FAILURE(path, line_num, line_col, raw_line,
                "expected non negative value");

    return val;
}

static void handle_org(StringView line, uint32_t *locctr, size_t line_num,
                       StringView raw_line)
{
    long val = parse_directive_value(line, line_num, raw_line);

    sv_trim_left(&line);
    size_t line_col = line.data - raw_line.data + 1;

    if (val > UINT16_MAX)
        FAILURE(path, line_num, line_col, raw_line, "value must be <= %d",
                UINT16_MAX);

    *locctr = val;

    return;
}

static void handle_ds(StringView line, uint32_t *locctr, size_t line_num,
                      StringView raw_line)
{
    long val = parse_directive_value(line, line_num, raw_line);

    sv_trim_left(&line);
    size_t line_col = line.data - raw_line.data + 1;

    if (val > UINT16_MAX + 1 - *locctr)
        FAILURE(path, line_num, line_col, raw_line,
                "directive exceeds address space");

    *locctr += val;

    return;
}

static void handle_db(StringView line, uint32_t *locctr, size_t line_num,
                      StringView raw_line, uint8_t pass2)
{
    StringView next = sv_next_token(&line);

    size_t line_col = next.data - raw_line.data + 1;

    if (next.count == 0)
        FAILURE(path, line_num, line_col, raw_line,
                "expected value, but got none");

    do {
        size_t line_col = next.data - raw_line.data + 1;

        if (*locctr >= UINT16_MAX + 1)
            FAILURE(path, line_num, line_col, raw_line,
                    "directive exceeds address space");

        if (pass2) {
            long val;
            parse_err rc = parse_number(&next, &val);

            if (rc == ERRBASE)
                FAILURE(path, line_num, line_col, raw_line, "invalid base");

            if (rc != OK)
                FAILURE(path, line_num, line_col, raw_line, "invalid value");
        }

        ++*locctr;
        next = sv_next_token(&line);
    } while (next.count != 0);

    return;
}

static void handle_dw(StringView line, uint32_t *locctr, size_t line_num,
                      StringView raw_line)
{
    size_t count = 1;
    StringView next = sv_next_token(&line);

    size_t line_col = next.data - raw_line.data + 1;

    if (next.count == 0)
        FAILURE(path, line_num, line_col, raw_line,
                "expected value, but got none");

    for (;;) {
        next = sv_next_token(&line);

        if (next.count == 0)
            break;

        line_col = next.data - raw_line.data + 1;

        ++count;
    }

    if (count > (UINT16_MAX + 1 - *locctr) / 2)
        FAILURE(path, line_num, line_col, raw_line,
                "directive exceeds address space");

    *locctr += 2 * count;

    return;
}

static void handle_str(StringView line, uint32_t *locctr, size_t line_num,
                       StringView raw_line)
{
    StringView str = {0};
    size_t line_col;

    int rc = sv_get_str_literal_doubleq(line, &str);

    sv_trim_left(&line);
    if (rc != 1) {
        line_col = line.data - raw_line.data + 1;
        FAILURE(path, line_num, line_col, raw_line,
                "expected double quoted string literal");
    }

    sv_remove_doubleq(&str);

    printf("line: " SV_FMT "\n", SV_ARGS(line));
    printf("string found: " SV_FMT "\n", SV_ARGS(str));

    line_col = str.data - raw_line.data + 1;

    if (str.count > UINT16_MAX + 1 - *locctr)
        FAILURE(path, line_num, line_col, raw_line,
                "directive exceeds address space");

    *locctr += str.count;

    return;
}

static void handle_equ(StringView line, StringView var, SymbolTable *symtab,
                       size_t line_num, StringView raw_line)
{
    size_t line_col = var.data - raw_line.data + 1;

    if (!is_valid(var))
        FAILURE(path, line_num, line_col, raw_line, "invalid label name");

    if (symbol_contains(symtab, var))
        FAILURE(path, line_num, line_col, raw_line, "duplicate label");

    StringView operand = sv_next_token(&line);

    line_col = operand.data - raw_line.data + 1;

    if (operand.count == 0)
        FAILURE(path, line_num, line_col, raw_line, "expected value");

    sv_trim(&line);
    if (line.count != 0) {
        line_col = line.data - raw_line.data + 1;
        FAILURE(path, line_num, line_col, raw_line,
                "only one operand expected");
    }

    long val;
    int rc = parse_number(&operand, &val);

    if (rc == ERRBASE)
        FAILURE(path, line_num, line_col, raw_line, "invalid base");

    if (rc != OK)
        FAILURE(path, line_num, line_col, raw_line, "invalid value");

    Symbol x = {.name = var, .kind = SYMBOL_CONSTANT, .value = val};
    da_append(*symtab, x);

    return;
}

int main(int argc, char **argv)
{

    if (argc <= 2) {
        print_usage();
        exit(1);
    }

    // extract target file
    path = argv[1];

    for (int i = 2; i < argc; ++i) {
        if (!strcmp(argv[i], "-o")) {
            if (i + 1 != argc)
                out_path = argv[i + 1];
            else {
                print_usage();
                exit(EXIT_FAILURE);
            }
        }
    }

    FILE *fp = fopen(path, "r");

    if (!fp) {
        perror("fopen");
        exit(EXIT_FAILURE);
    }

    size_t file_size;
    char *file_buffer = read_entire_file(path, &file_size);

    StringView file_orig = sv(file_buffer);
    StringView file = sv(file_buffer);

    // first pass -- goal: find labels
    SymbolTable SYMTAB = {0};
    uint32_t LOCCTR = 0;

    size_t line_num = 0, line_col = 0;

    while (file.count > 0) {
        line_num++;
        StringView raw_line = sv_chop_by_delim(&file, '\n');
        StringView line = raw_line;

        sv_remove_comment(&line);
        sv_trim(&line);

        printf("processing %s:%zu:%zu -> " SV_FMT "\n", path, line_num,
               line_col, SV_ARGS(line));

        if (line.count == 0)
            continue;

        // check for EQU directive: var EQU imed
        StringView line_copy = line;
        StringView var = sv_next_token(&line_copy);
        StringView equ = sv_next_token(&line_copy);

        if (sv_eq_cstr_ignore_case(equ, "EQU")) {
            handle_equ(line_copy, var, &SYMTAB, line_num, raw_line);
            continue;
        }

        StringView symbol = {0};

        if (has_label(line)) {
            symbol = sv_chop_by_delim(&line, ':');

            printf("SYMBOL FOUND: " SV_FMT "\n", SV_ARGS(symbol));

            if (symbol.count == 0) {
                FAILURE(path, line_num, line_col, raw_line,
                        "label must have a identifier");
            }

            if (LOCCTR > UINT16_MAX) {
                FAILURE(path, line_num, line_col, raw_line,
                        "label exceeds address space");
            }

            if (symbol_contains(&SYMTAB, symbol)) {
                FAILURE(path, line_num, line_col, raw_line, "duplicate label");
            }

            if (!is_valid(symbol)) {
                FAILURE(path, line_num, line_col, raw_line,
                        "invalid label name");
            }

            Symbol label = {
                .name = symbol, .kind = SYMBOL_ADDR, .addr = LOCCTR};
            da_append(SYMTAB, label);
        }

        if (line.count == 0)
            continue;

        // read next token (mnemonic or directive)
        StringView tag = sv_next_token(&line);

        if (sv_eq_cstr_ignore_case(tag, "ORG")) {
            handle_org(line, &LOCCTR, line_num, raw_line);
            continue;
        }

        if (sv_eq_cstr_ignore_case(tag, "DS")) { // define storage
            handle_ds(line, &LOCCTR, line_num, raw_line);
            continue;
        }

        if (sv_eq_cstr_ignore_case(tag, "DB")) { // define byte
            handle_db(line, &LOCCTR, line_num, raw_line, 0);
            continue;
        }

        if (sv_eq_cstr_ignore_case(tag, "DW")) { // define word
            handle_dw(line, &LOCCTR, line_num, raw_line);
            continue;
        }

        if (sv_eq_cstr_ignore_case(tag, "STR")) { // define string
            handle_str(line, &LOCCTR, line_num, raw_line);
            continue;
        }

        size_t i;
        for (i = 0; i < SAPIENS_INSTRUCTION_COUNT; ++i) {
            const Instruction n = SAPIENS_INSTRUCTIONS[i];

            if (sv_eq_cstr_ignore_case(tag, n.mnemonic)) {
                printf("mnemonic found: %s\n", n.mnemonic);
                uint8_t is_valid;

                StringView operand = sv_next_token(&line);
                AddressingFlags mode = check_instr_addr_mode(tag, operand);

                if (mode == ERR_NO_OPERAND)
                    FAILURE(path, line_num, line_col, raw_line,
                            "expected operando found none");

                if (mode == ERR_INVALID)
                    FAILURE(path, line_num, line_col, raw_line,
                            "invalid operand");

                printf("Operand: " SV_FMT "\n", SV_ARGS(operand));
                printf("mode found for %s: %s\n", n.mnemonic,
                       get_addr_mode_name(mode));

                // NOP and HLT has supported_modes == 0, we have to check
                // that case
                if (mode == MODE_NO_OPERAND) {
                    is_valid = n.supported_modes == 0;
                } else {
                    is_valid = (n.supported_modes & mode) != 0;
                }

                if (is_valid) {
                    size_t instr_size = get_instr_size(&n, mode);

                    if (LOCCTR + instr_size > UINT16_MAX + 1) {
                        FAILURE(path, line_num, line_col, raw_line,
                                "instruction exceeds address space");
                    }

                    LOCCTR += instr_size;
                } else {
                    FAILURE(path, line_num, line_col, raw_line,
                            "Incorrect addressing mode");
                }
                break;
            }
        }

        if (i == SAPIENS_INSTRUCTION_COUNT) {
            FAILURE(path, line_num, line_col, raw_line, "Unknown instruction");
        }
    }

    for (size_t i = 0; i < SYMTAB.count; ++i)
        if (SYMTAB.items[i].kind == SYMBOL_ADDR)
            printf(SV_FMT " @ %d\n", SV_ARGS(SYMTAB.items[i].name),
                   SYMTAB.items[i].addr);
        else
            printf(SV_FMT " : %ld\n", SV_ARGS(SYMTAB.items[i].name),
                   SYMTAB.items[i].value);

    // pass 2
    puts("starting pass 2 phase");

    file = file_orig;
    LOCCTR = 0;
    line_num = 0;
    while (file.count > 0) {
        line_num++;
        StringView raw_line = sv_chop_by_delim(&file, '\n');
        StringView line = raw_line;
        sv_remove_comment(&line);
        sv_trim(&line);

        printf("processing line %zu: " SV_FMT "\n", line_num, SV_ARGS(line));
        if (line.count == 0)
            continue;

        if (has_label(line))
            (void)sv_chop_by_delim(&line, ':');

        sv_trim_left(&line);
        if (line.count == 0)
            continue; // label only line

        // read next token (mnemonic or directive)
        StringView tag = sv_next_token(&line);
        StringView operand = sv_next_token(&line);
        AddressingFlags mode = check_instr_addr_mode(tag, operand);

        if (mode == ERR_NO_OPERAND)
            FAILURE(path, line_num, line_col, raw_line,
                    "expected operand found none");

        if (mode == ERR_INVALID)
            FAILURE(path, line_num, line_col, raw_line, "invalid operand");
    }

    free(file_buffer);
    free(SYMTAB.items);
    fclose(fp);
    return 0;
}
