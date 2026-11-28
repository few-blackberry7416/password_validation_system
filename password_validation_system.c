/*
 * Password Validation System
 * Course: C Programming (DCSE0151)
 * Project: Password Validation System
 *
 * Demonstrates concepts from Modules 1-5:
 * 1. Basic C, algorithmic logic, input/output
 * 2. Operators, decisions, loops, arrays and strings
 * 3. User-defined functions, call-by-value, pointer-based
 *    call-by-reference, recursion, scope and storage classes
 * 4. Structures, nested structures, array of structures,
 *    union, enum and typedef
 * 5. malloc, calloc, realloc, free, text/binary file handling,
 *    formatted file operations and file positioning
 *
 * Security note:
 * This educational program validates a password in memory.
 * It does NOT save the actual password to any file.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

#define MIN_PASSWORD_LENGTH 8
#define MAX_RECORDS 5
#define TEXT_FILE "validation_results.txt"
#define BINARY_FILE "validation_results.bin"

typedef enum {
    STATUS_INVALID = 0,
    STATUS_VALID = 1
} ValidationStatus;

typedef struct {
    int has_upper;
    int has_lower;
    int has_digit;
    int has_special;
} CharacterChecks;

/* Nested structure: password information contains a set of checks. */
typedef struct {
    size_t length;
    CharacterChecks checks;
    ValidationStatus status;
} PasswordDetails;

typedef struct {
    unsigned int record_number;
    PasswordDetails details;
} ValidationRecord;

/* Union demonstration: members share the same memory. */
typedef union {
    int integer_value;
    float decimal_value;
    char character_value;
} DataExample;

/* Storage class demonstration: static value persists between calls. */
static unsigned int validation_count = 0;

/* Function prototypes */
static char *read_password_dynamic(void);
static size_t password_length_by_value(const char *password);
static void scan_characters_recursive(const char *password,
                                      size_t index,
                                      CharacterChecks *checks);
static void validate_password(const char *password,
                             PasswordDetails *details);
static void display_result(const PasswordDetails *details);
static void demonstrate_union(void);
static void demonstrate_matrix_addition(void);
static void save_text_record(const ValidationRecord *record);
static void save_binary_record(const ValidationRecord *record);
static void demonstrate_file_positioning(void);
static void show_storage_class_and_scope(void);

/* Call-by-value: length is returned; original data is not modified. */
static size_t password_length_by_value(const char *password)
{
    size_t length = 0;

    while (password[length] != '\0') {
        length++;
    }
    return length;
}

/*
 * Recursive character examination.
 * Pointer parameter checks allows this function to update the caller's
 * CharacterChecks structure (pointer-based call-by-reference).
 */
static void scan_characters_recursive(const char *password,
                                      size_t index,
                                      CharacterChecks *checks)
{
    unsigned char current;

    if (password[index] == '\0') {
        return; /* Base case: all characters have been checked. */
    }

    current = (unsigned char)password[index];

    if (isupper(current)) {
        checks->has_upper = 1;
    } else if (islower(current)) {
        checks->has_lower = 1;
    } else if (isdigit(current)) {
        checks->has_digit = 1;
    } else {
        checks->has_special = 1;
    }

    scan_characters_recursive(password, index + 1, checks);
}

/* Validate the password and update the supplied structure through a pointer. */
static void validate_password(const char *password,
                             PasswordDetails *details)
{
    details->length = password_length_by_value(password);

    details->checks.has_upper = 0;
    details->checks.has_lower = 0;
    details->checks.has_digit = 0;
    details->checks.has_special = 0;

    scan_characters_recursive(password, 0, &details->checks);

    details->status =
        (details->length >= MIN_PASSWORD_LENGTH &&
         details->checks.has_upper &&
         details->checks.has_lower &&
         details->checks.has_digit &&
         details->checks.has_special)
        ? STATUS_VALID : STATUS_INVALID;

    validation_count++;
}

/*
 * Dynamically read a password.
 * malloc/calloc allocate memory; realloc expands it as needed;
 * free is used by the caller after validation.
 */
static char *read_password_dynamic(void)
{
    size_t capacity = 16;
    size_t length = 0;
    int input;
    char *password = (char *)calloc(capacity, sizeof(char));

    if (password == NULL) {
        printf("Memory allocation failed.\n");
        return NULL;
    }

    printf("Enter password: ");

    while ((input = getchar()) != '\n' && input != EOF) {
        if (length + 1 >= capacity) {
            size_t new_capacity = capacity * 2;
            char *temporary = (char *)realloc(password, new_capacity);

            if (temporary == NULL) {
                free(password);
                printf("Unable to expand password buffer.\n");
                return NULL;
            }

            password = temporary;
            capacity = new_capacity;
        }

        password[length++] = (char)input;
    }

    password[length] = '\0';
    return password;
}

static void display_result(const PasswordDetails *details)
{
    printf("\nPassword length: %zu\n", details->length);
    printf("Uppercase letter: %s\n",
           details->checks.has_upper ? "Present" : "Missing");
    printf("Lowercase letter: %s\n",
           details->checks.has_lower ? "Present" : "Missing");
    printf("Digit: %s\n",
           details->checks.has_digit ? "Present" : "Missing");
    printf("Special character: %s\n",
           details->checks.has_special ? "Present" : "Missing");

    if (details->length < MIN_PASSWORD_LENGTH) {
        printf("Length requirement: Missing (minimum %d characters)\n",
               MIN_PASSWORD_LENGTH);
    } else {
        printf("Length requirement: Met\n");
    }

    if (details->status == STATUS_VALID) {
        printf("Result: Password is valid.\n");
    } else {
        printf("Result: Password is invalid.\n");
    }
}

/* Demonstrates a union; only the currently assigned member is used. */
static void demonstrate_union(void)
{
    DataExample example;

    example.integer_value = 25;
    printf("\nUnion demonstration - integer member: %d\n",
           example.integer_value);

    example.character_value = 'C';
    printf("Union demonstration - character member: %c\n",
           example.character_value);
}


/* Explicit malloc demonstration, complementing calloc/realloc in input. */
static void demonstrate_malloc(void)
{
    int *values = (int *)malloc(3 * sizeof(int));
    int i;

    if (values == NULL) {
        printf("malloc demonstration could not allocate memory.\n");
        return;
    }

    for (i = 0; i < 3; i++) {
        values[i] = (i + 1) * 10;
    }

    printf("\n malloc demonstration values: ");
    for (i = 0; i < 3; i++) {
        printf("%d ", values[i]);
    }
    printf("\n");

    free(values);
}

/* Module 2 matrix-operation demonstration (2 x 2 matrix addition). */
static void demonstrate_matrix_addition(void)
{
    int first[2][2] = {{1, 2}, {3, 4}};
    int second[2][2] = {{5, 6}, {7, 8}};
    int sum[2][2];
    int row, column;

    printf("\n2 x 2 matrix addition demonstration:\n");

    for (row = 0; row < 2; row++) {
        for (column = 0; column < 2; column++) {
            sum[row][column] = first[row][column] +
                               second[row][column];
            printf("%d ", sum[row][column]);
        }
        printf("\n");
    }
}

/* Formatted text-file output. Password text itself is never written. */
static void save_text_record(const ValidationRecord *record)
{
    FILE *file = fopen(TEXT_FILE, "a");

    if (file == NULL) {
        perror("Could not open text output file");
        return;
    }

    fprintf(file,
            "Record %u | Length: %zu | Upper: %d | Lower: %d "
            "| Digit: %d | Special: %d | Result: %s\n",
            record->record_number,
            record->details.length,
            record->details.checks.has_upper,
            record->details.checks.has_lower,
            record->details.checks.has_digit,
            record->details.checks.has_special,
            record->details.status == STATUS_VALID ? "Valid" : "Invalid");

    fclose(file);
}

/* Binary-file output stores validation metadata, not the password. */
static void save_binary_record(const ValidationRecord *record)
{
    FILE *file = fopen(BINARY_FILE, "ab");

    if (file == NULL) {
        perror("Could not open binary output file");
        return;
    }

    if (fwrite(record, sizeof(*record), 1, file) != 1) {
        perror("Could not write binary record");
    }

    fclose(file);
}

/* Demonstrates ftell, fseek and rewind on the text result file. */
static void demonstrate_file_positioning(void)
{
    FILE *file = fopen(TEXT_FILE, "r");
    long position;

    if (file == NULL) {
        printf("File positioning demo skipped: no text file yet.\n");
        return;
    }

    position = ftell(file);
    printf("\nFile position at open: %ld\n", position);

    if (fseek(file, 0, SEEK_END) == 0) {
        printf("File size (position at end): %ld bytes\n", ftell(file));
    }

    rewind(file);
    printf("Position after rewind: %ld\n", ftell(file));

    fclose(file);
}

/* Demonstrates local scope and static storage duration. */
static void show_storage_class_and_scope(void)
{
    auto int local_value = 10; /* auto local variable */
    register int quick_value = 2; /* register is a storage-class example */

    printf("\nScope/storage demo: local=%d, register example=%d\n",
           local_value, quick_value);
    printf("Static validation counter: %u\n", validation_count);
}

int main(void)
{
    ValidationRecord records[MAX_RECORDS];
    int record_count = 0;
    int choice;
    int i;

    printf("====================================\n");
    printf("     PASSWORD VALIDATION SYSTEM     \n");
    printf("====================================\n");
    printf("Rules: minimum %d characters, uppercase, lowercase,\n",
           MIN_PASSWORD_LENGTH);
    printf("       digit and special character.\n");

    do {
        char *password;
        PasswordDetails details;

        printf("\nValidation %d of %d\n", record_count + 1, MAX_RECORDS);
        password = read_password_dynamic();

        if (password == NULL) {
            return EXIT_FAILURE;
        }

        validate_password(password, &details);
        display_result(&details);

        /* Store only the validation summary in the session array. */
        records[record_count].record_number =
            (unsigned int)(record_count + 1);
        records[record_count].details = details;

        save_text_record(&records[record_count]);
        save_binary_record(&records[record_count]);

        free(password); /* Release dynamically allocated memory. */
        record_count++;

        if (record_count >= MAX_RECORDS) {
            break;
        }

        printf("\nValidate another password? (1 = Yes, 0 = No): ");
        if (scanf("%d", &choice) != 1) {
            choice = 0;
        }

        /* Remove remaining characters from the input line. */
        while (getchar() != '\n' && !feof(stdin)) {
            /* discard */
        }

    } while (choice == 1);

    printf("\nSession summary (array of structures):\n");
    for (i = 0; i < record_count; i++) {
        printf("Record %u: %s, length %zu\n",
               records[i].record_number,
               records[i].details.status == STATUS_VALID
                   ? "Valid" : "Invalid",
               records[i].details.length);
    }

    demonstrate_union();
    demonstrate_malloc();
    demonstrate_matrix_addition();
    show_storage_class_and_scope();
    demonstrate_file_positioning();

    printf("\nText results saved to: %s\n", TEXT_FILE);
    printf("Binary results saved to: %s\n", BINARY_FILE);
    printf("Note: Passwords themselves are not saved.\n");

    return EXIT_SUCCESS;
}
