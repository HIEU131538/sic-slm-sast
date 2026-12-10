/* TEMPLATE GENERATED TESTCASE FILE (fixture mo phong Juliet, dung cho test) */
#include "std_testcase.h"
#include <wchar.h>

#ifndef OMITBAD

void CWE78_OS_Command_Injection__char_environment_system_01_bad()
{
    char * data;
    char dataBuffer[100] = "ls ";
    data = dataBuffer;
    {
        /* POTENTIAL FLAW: Read data from an environment variable */
        char * environment = getenv("ADD");
        if (environment != NULL)
        {
            strncat(data, environment, 100 - strlen(data) - 1);
        }
    }
    /* POTENTIAL FLAW: Execute command in data possibly leading to command injection */
    if (system(data) != 0)
    {
        printLine("command execution failed!");
        exit(1);
    }
}

#endif /* OMITBAD */

#ifndef OMITGOOD

/* goodG2B uses the GoodSource with the BadSink */
static void goodG2B()
{
    char * data;
    char dataBuffer[100] = "ls ";
    data = dataBuffer;
    /* FIX: Append a fixed string to data (not user / external input) */
    strcat(data, "*.*");
    if (system(data) != 0)
    {
        printLine("command execution failed!");
        exit(1);
    }
}

void CWE78_OS_Command_Injection__char_environment_system_01_good()
{
    goodG2B();
}

#endif /* OMITGOOD */
