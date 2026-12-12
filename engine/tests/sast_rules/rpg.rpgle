**free
// Original test sample for the RPG rules.
// ruleid: nervve.rpg.debug-left-on
ctl-opt dftactgrp(*no) debug(*yes);

dcl-pr runCmd extpgm('QCMDEXC');
  cmd char(200) const;
  len packed(15:5) const;
end-pr;

dcl-s userName char(10);
dcl-s cmd char(200);
dcl-s stmt varchar(300);
// ruleid: nervve.rpg.credential-in-source
dcl-c DB_PASSWORD const('Sup3rSecret');

// ruleid: nervve.rpg.command-built-from-text
qcmdexc('DLTF FILE(QTEMP/' + %trim(userName) + ')' : 40);
// ruleid: nervve.rpg.command-call
qcmdexc('CLRPFM FILE(MYLIB/WORK)' : 24);

// ruleid: nervve.rpg.dynamic-sql-from-variable
exec sql prepare s1 from :stmt;
// ok: nervve.rpg.dynamic-sql-from-variable
exec sql select name into :userName from users where id = 1;

// ruleid: nervve.rpg.public-authority-too-broad
cmd = 'CRTPGM PGM(MYLIB/X) AUT(*ALL)';

// ruleid: nervve.rpg.adopted-authority
cmd = 'CRTBNDRPG PGM(MYLIB/X) USRPRF(*OWNER)';

// ruleid: nervve.rpg.path-built-from-text
fd = open('/home/data/' + %trim(userName) : O_RDONLY);

// ruleid: nervve.rpg.sensitive-value-displayed
dsply ('pwd is ' + password);
