unit Sample;
// Original test sample for the Delphi rules.
interface
implementation

procedure Demo(const UserName, Cmd: string; Buf: PChar);
var
  token: string;
begin
  // ruleid: nervve.delphi.sql-built-by-concatenation
  Query1.SQL.Text := 'SELECT * FROM users WHERE name = ''' + UserName + '''';
  // ok: nervve.delphi.sql-built-by-concatenation
  Query1.SQL.Text := 'SELECT * FROM users WHERE name = :n';

  // ruleid: nervve.delphi.process-started-from-string
  ShellExecute(0, 'open', PChar('cmd.exe'), PChar('/c ' + Cmd), nil, 1);
  // ok: nervve.delphi.process-started-from-string
  ShellExecute(0, 'open', 'notepad.exe', nil, nil, 1);

  // ruleid: nervve.delphi.unbounded-string-copy
  StrCopy(Buf, PChar(UserName));
  // ok: nervve.delphi.unbounded-string-copy
  StrLCopy(Buf, PChar(UserName), 63);

  // ruleid: nervve.delphi.weak-hash-or-cipher
  H := TIdHashMessageDigest5.Create;

  // ruleid: nervve.delphi.credential-in-source
  DbPassword := 'Sup3rSecret';
  // ok: nervve.delphi.credential-in-source
  DbPassword := GetSecret('db');

  // ruleid: nervve.delphi.tls-checks-disabled
  Http.IOHandler.SSLOptions.VerifyMode := [];

  // ruleid: nervve.delphi.file-path-built-from-text
  DeleteFile(BaseDir + UserName);
  // ok: nervve.delphi.file-path-built-from-text
  DeleteFile(FixedName);

  try
    DoWork;
  // ruleid: nervve.delphi.exception-swallowed
  except end;

  try
    DoWork;
  except
    on E: Exception do
      // ruleid: nervve.delphi.exception-text-shown-to-user
      ShowMessage(E.Message);
  end;

  // ruleid: nervve.delphi.non-cryptographic-random
  token := token + IntToStr(Random(9999));
end;

// ruleid: nervve.delphi.checks-compiled-out
{$R-}
end.
