      * Original test sample for the COBOL rules.
       IDENTIFICATION DIVISION.
       PROGRAM-ID. SAMPLE.
       ENVIRONMENT DIVISION.
       CONFIGURATION SECTION.
      * // ruleid: nervve.cobol.debugging-mode-on
       SOURCE-COMPUTER. IBM-Z WITH DEBUGGING MODE.
       INPUT-OUTPUT SECTION.
       FILE-CONTROL.
      * // ruleid: nervve.cobol.file-name-from-data-item
           SELECT OUT-FILE ASSIGN TO DYNAMIC WS-NAME.
       DATA DIVISION.
       WORKING-STORAGE SECTION.
      * // ruleid: nervve.cobol.credential-in-source
       01 DB-PASSWORD       PIC X(12) VALUE "Sup3rSecret".
       01 DB-USER           PIC X(8)  VALUE "APPUSER".
       01 WS-CMD            PIC X(80).
       01 WS-PGM            PIC X(8).
       01 WS-OUT            PIC X(20).
       PROCEDURE DIVISION.
      * // ruleid: nervve.cobol.operating-system-command
           CALL "SYSTEM" USING WS-CMD.
      * // ok: nervve.cobol.operating-system-command
           CALL "AUDITLOG" USING WS-CMD.
      * *> CALL "SYSTEM" USING WS-CMD.
      * // ruleid: nervve.cobol.dynamic-sql-from-field
           EXEC SQL EXECUTE IMMEDIATE :WS-CMD END-EXEC.
      * // ok: nervve.cobol.dynamic-sql-from-field
           EXEC SQL SELECT NAME INTO :WS-OUT FROM T END-EXEC.
      * // ruleid: nervve.cobol.call-by-data-name
           CALL WS-PGM USING WS-CMD.
      * // ruleid: nervve.cobol.string-without-overflow-check
           STRING DB-USER DELIMITED BY SIZE
                  WS-CMD  DELIMITED BY SPACE
                  INTO WS-OUT.
      * // ok: nervve.cobol.string-without-overflow-check
           STRING DB-USER DELIMITED BY SIZE
                  INTO WS-OUT
                  ON OVERFLOW PERFORM FAIL-ROUTINE
           END-STRING.
      * // ruleid: nervve.cobol.arithmetic-without-size-error
           COMPUTE WS-AMT = WS-A * WS-B.
      * // ok: nervve.cobol.arithmetic-without-size-error
           COMPUTE WS-AMT = WS-A * WS-B
                 ON SIZE ERROR PERFORM FAIL-ROUTINE
           END-COMPUTE.
      * // ruleid: nervve.cobol.cics-call-without-response-check
           EXEC CICS READ FILE('CUST') INTO(WS-REC) RIDFLD(WS-KEY)
           END-EXEC.
      * // ok: nervve.cobol.cics-call-without-response-check
           EXEC CICS READ FILE('CUST') INTO(WS-REC) RIDFLD(WS-KEY)
                RESP(WS-RESP) END-EXEC.
      * // ruleid: nervve.cobol.sensitive-field-displayed
           DISPLAY "PWD IS " DB-PASSWORD.
           STOP RUN.
