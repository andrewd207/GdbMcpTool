// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026, Andrew Haines
program Main;

{
  GDB MCP Server
  ==============
  A Model Context Protocol server (stdio transport, JSON-RPC 2.0) that
  exposes the GNU debugger to AI coding assistants.

  Tools:
    debug_start    — launch gdb on a binary, return session_id + banner
    winedbg_start  — launch winedbg (with optional WINEPREFIX) for a Windows binary
    debug_send     — send an ordered list of gdb commands, return output
    debug_wait     — keep blocking for the prompt after a debug_send timed out
    debug_poll     — return any output that buffered up since the last call
    debug_stderr   — return + clear the stderr buffer for a session
    debug_status   — show inferior run state and elapsed/total time in ms
    debug_break_at — arm a timer to send a signal after N ms
    debug_signal   — send a POSIX signal to the gdb process (e.g. SIGINT for Ctrl+C)
    debug_stop     — terminate gdb and free the session
    list_orphans   — list gdb processes left over from a previous server run
    kill_orphans   — terminate verified orphan gdb processes

  Architecture notes:
    The main loop polls stdin (fd 0) with a short timeout (TickMs).  In
    between polls it Pump()s every active TGdbSession so that any output
    produced while no MCP request is in flight is captured into the
    session's stdout/stderr buffers and is not lost.  Tools like
    debug_poll let callers fetch that asynchronously buffered output.

    stderr is kept on its own pipe and its own buffer.  When a tool
    response is built, we check HasStderr and append a one-line hint
    "[stderr available: call debug_stderr]" so the caller knows to fetch
    it.  This matches the user's preference for surfacing stderr without
    interleaving it into the main command stream.
}

{$mode objfpc}{$H+}

uses
  SysUtils, Classes, BaseUnix, fpjson, jsonparser, jsonscanner,
  uGdbSession;

const
  GdbBin            = '/usr/bin/gdb';
  WineDbgBin        = '/usr/bin/winedbg';
  SessionFileDir    = '/tmp/';
  SessionFilePrefix = 'gdb-mcp-sessions-';
  { Hard wall-clock ceiling for a single WaitForPrompt. WaitForPrompt also
    applies a shorter idle bound internally, so a quiet gdb returns in ~3 s;
    this cap only bites when gdb streams output continuously. debug_send lets
    callers raise it per-call via "timeout_ms" for slow commands like attach. }
  PromptTimeoutMs   = 10000;
  PromptTickMs      = 5;
  IdleTickMs        = 10;        { stdin-idle pump cadence }
  MaxSessions       = 32;

type
  TSlot = record
    Active:  Boolean;
    ID:      string;
    Binary:  string;
    Session: TGdbSession;
  end;

var
  GSlots:        array of TSlot;
  GNextID:       Integer = 1;
  GSessionFile:  string;
  GStdinBuf:     string = '';

{ ---------- session file (for orphan tracking across server restarts) ---------- }

procedure SessionFileAdd(const SID: string; APid: Integer; const ABinary: string);
var
  F: TextFile;
begin
  AssignFile(F, GSessionFile);
  try
    if FileExists(GSessionFile) then Append(F) else Rewrite(F);
    WriteLn(F, SID, #9, APid, #9, ABinary);
  finally
    CloseFile(F);
  end;
end;

procedure SessionFileRemove(const SID: string);
var
  Lines: TStringList;
  I, Tab: Integer;
  Line: string;
begin
  if not FileExists(GSessionFile) then Exit;
  Lines := TStringList.Create;
  try
    Lines.LoadFromFile(GSessionFile);
    for I := Lines.Count - 1 downto 0 do
    begin
      Line := Lines[I];
      Tab  := Pos(#9, Line);
      if (Tab > 0) and (Copy(Line, 1, Tab - 1) = SID) then
        Lines.Delete(I);
    end;
    if Lines.Count = 0 then DeleteFile(GSessionFile)
    else                    Lines.SaveToFile(GSessionFile);
  finally
    Lines.Free;
  end;
end;

{ Read /proc/<pid>/cmdline and check it contains GdbBin. }
function IsGdbProcess(APid: Integer): Boolean;
var
  F: TFileStream;
  S: TStringStream;
  Cmd: string;
begin
  Result := False;
  if APid <= 0 then Exit;
  if FpKill(APid, 0) <> 0 then Exit;          { not alive }
  try
    F := TFileStream.Create('/proc/' + IntToStr(APid) + '/cmdline', fmOpenRead or fmShareDenyNone);
    try
      S := TStringStream.Create('');
      try
        S.CopyFrom(F, 0);
        Cmd := S.DataString;
      finally
        S.Free;
      end;
    finally
      F.Free;
    end;
  except
    Exit;
  end;
  Result := Pos(GdbBin, Cmd) > 0;
end;

{ ---------- slot bookkeeping ---------- }

function FindSlot(const SID: string): Integer;
var I: Integer;
begin
  Result := -1;
  for I := 0 to High(GSlots) do
    if GSlots[I].Active and (GSlots[I].ID = SID) then Exit(I);
end;

function AllocSlot: Integer;
var I: Integer;
begin
  for I := 0 to High(GSlots) do
    if not GSlots[I].Active then Exit(I);
  Result := -1;
end;

{ Pump every active session.  Called between stdin polls so output produced
  while no request is in flight still accumulates in the buffers. }
procedure PumpAll;
var I: Integer;
begin
  for I := 0 to High(GSlots) do
    if GSlots[I].Active and (GSlots[I].Session <> nil) then
      GSlots[I].Session.Pump;
end;

{ ---------- non-blocking stdin ---------- }

{ Returns one complete line (without trailing newline) if available,
  else ''.  Returns the literal string #0 + 'EOF' on EOF so callers can
  distinguish from an idle tick. }
function TryReadLine: string;
var
  PFD:     TPollFd;
  R, N:    Integer;
  Buf:     array[0..4095] of Byte;
  NL:      Integer;
begin
  Result := '';
  { Drain any already-readable bytes (could be multiple lines in one chunk). }
  PFD.fd      := 0;
  PFD.events  := POLLIN;
  PFD.revents := 0;
  R := FpPoll(@PFD, 1, 0);
  if R > 0 then
  begin
    N := FpRead(0, Buf, SizeOf(Buf));
    if N <= 0 then
    begin
      { Don't signal EOF if we still have a buffered line — flush it first. }
      if Pos(#10, GStdinBuf) = 0 then
      begin
        Result := #0 + 'EOF';
        Exit;
      end;
    end
    else
    begin
      SetLength(GStdinBuf, Length(GStdinBuf) + N);
      Move(Buf[0], GStdinBuf[Length(GStdinBuf) - N + 1], N);
    end;
  end;
  NL := Pos(#10, GStdinBuf);
  if NL > 0 then
  begin
    Result    := Copy(GStdinBuf, 1, NL - 1);
    GStdinBuf := Copy(GStdinBuf, NL + 1, Length(GStdinBuf));
    { strip trailing CR if present }
    if (Length(Result) > 0) and (Result[Length(Result)] = #13) then
      SetLength(Result, Length(Result) - 1);
  end;
end;

{ ---------- JSON-RPC helpers ---------- }

function JStr(const S: string): TJSONString;
begin
  Result := TJSONString.Create(S);
end;

function MakeTextContent(const S: string): TJSONObject;
var Arr: TJSONArray; Item: TJSONObject;
begin
  Item := TJSONObject.Create;
  Item.Add('type', 'text');
  Item.Add('text', S);
  Arr := TJSONArray.Create;
  Arr.Add(Item);
  Result := TJSONObject.Create;
  Result.Add('content', Arr);
  Result.Add('isError', False);
end;

procedure WriteResponse(AObj: TJSONObject);
var S: string;
begin
  S := AObj.AsJSON;
  WriteLn(S);
  Flush(Output);
end;

procedure SendResult(AId: TJSONData; AResult: TJSONData);
var Obj: TJSONObject;
begin
  Obj := TJSONObject.Create;
  Obj.Add('jsonrpc', '2.0');
  if AId = nil then Obj.Add('id', TJSONNull.Create)
  else              Obj.Add('id', AId.Clone);
  Obj.Add('result', AResult);
  try WriteResponse(Obj); finally Obj.Free; end;
end;

procedure SendError(AId: TJSONData; ACode: Integer; const AMsg: string);
var Obj, Err: TJSONObject;
begin
  Err := TJSONObject.Create;
  Err.Add('code', ACode);
  Err.Add('message', AMsg);
  Obj := TJSONObject.Create;
  Obj.Add('jsonrpc', '2.0');
  if AId = nil then Obj.Add('id', TJSONNull.Create)
  else              Obj.Add('id', AId.Clone);
  Obj.Add('error', Err);
  try WriteResponse(Obj); finally Obj.Free; end;
end;

{ ---------- tool helpers ---------- }

{ Return the last ACount lines of S, or S unchanged if ACount <= 0. }
function TailLines(const S: string; ACount: Integer): string;
var
  Lines: TStringList;
  Start: Integer;
begin
  if ACount <= 0 then Exit(S);
  Lines := TStringList.Create;
  try
    Lines.Text := S;
    Start := Lines.Count - ACount;
    if Start <= 0 then Exit(S);
    Result := '';
    while Start < Lines.Count do
    begin
      if Result <> '' then Result := Result + LineEnding;
      Result := Result + Lines[Start];
      Inc(Start);
    end;
  finally
    Lines.Free;
  end;
end;

{ Count newline-delimited lines in S (trailing newline does not add a line). }
function CountLines(const S: string): Integer;
var I: Integer;
begin
  if S = '' then Exit(0);
  Result := 1;
  for I := 1 to Length(S) do
    if S[I] = #10 then Inc(Result);
  if S[Length(S)] = #10 then Dec(Result);
end;

{ Append a stderr-availability hint (with line count) if Slot has buffered stderr. }
function WithStderrHint(ASlot: Integer; const Body: string): string;
var LineCount: Integer;
begin
  Result := Body;
  LineCount := GSlots[ASlot].Session.StderrLineCount;
  if LineCount > 0 then
  begin
    if (Result <> '') and (Result[Length(Result)] <> #10) then
      Result := Result + #10;
    Result := Result + '[stderr available (' + IntToStr(LineCount)
                     + ' lines): call debug_stderr with session_id="'
                     + GSlots[ASlot].ID + '"]';
  end;
end;

{ ---------- tool implementations ---------- }

{ Send the settings that keep gdb from ever blocking on an interactive
  sub-prompt, then drain (and discard) their output. Safe to call on a fresh
  gdb session; not used for winedbg (different command set). }
procedure HardenGdb(ASess: TGdbSession);
const
  HardenCmds: array[0..3] of string = (
    'set pagination off',   { no "--Type <return> to continue--" paging }
    'set confirm off',      { no "y or n?" confirmations (e.g. on attach/kill) }
    'set height 0',         { unlimited page height — belt-and-braces with pagination }
    'set width 0'           { don't wrap; avoids odd paging interactions }
  );
var I: Integer;
begin
  for I := 0 to High(HardenCmds) do
  begin
    if not ASess.IsRunning then Exit;
    ASess.SendLine(HardenCmds[I]);
    ASess.WaitForPrompt(PromptTimeoutMs, PromptTickMs);
  end;
end;

function ToolDebugStart(AArgs: TJSONObject): TJSONObject;
var
  Binary, ExtraArgs, SID, Banner: string;
  Slot: Integer;
  Sess: TGdbSession;
begin
  Binary    := AArgs.Get('binary', '');
  ExtraArgs := AArgs.Get('args', '');
  if Binary = '' then
    Exit(MakeTextContent('Error: missing required parameter "binary"'));
  if not FileExists(Binary) then
    Exit(MakeTextContent('Error: binary not found: ' + Binary));
  if not FileExists(GdbBin) then
    Exit(MakeTextContent('Error: gdb not found at ' + GdbBin));

  Slot := AllocSlot;
  if Slot < 0 then
    Exit(MakeTextContent('Error: too many active sessions (max '
                         + IntToStr(MaxSessions) + ')'));

  Sess := TGdbSession.Create;
  if not Sess.Start(Binary, ExtraArgs) then
  begin
    Sess.Free;
    Exit(MakeTextContent('Error: failed to launch gdb'));
  end;

  SID := 'gdb_' + IntToStr(GNextID); Inc(GNextID);
  GSlots[Slot].Active  := True;
  GSlots[Slot].ID      := SID;
  GSlots[Slot].Binary  := Binary;
  GSlots[Slot].Session := Sess;
  SessionFileAdd(SID, Sess.Pid, Binary);

  Banner := Sess.WaitForPrompt(PromptTimeoutMs, PromptTickMs);

  { Harden the session up front so a complex/verbose command can't wedge gdb
    on an interactive sub-prompt the prompt matcher doesn't recognise
    (pagination "--Type <return>--", "[answered Y; ...]" confirmations, wide
    output paging). Output from these is drained and dropped, not returned. }
  HardenGdb(Sess);

  if ExtraArgs <> '' then
  begin
    Sess.SendLine('set args ' + ExtraArgs);
    Banner := Banner + Sess.WaitForPrompt(PromptTimeoutMs, PromptTickMs);
  end;

  Result := MakeTextContent('session_id: ' + SID + #10 +
                            WithStderrHint(Slot, Banner));
end;

function ToolWineDbgStart(AArgs: TJSONObject): TJSONObject;
var
  Binary, ExtraArgs, WinePrefix, SID, Banner: string;
  Slot: Integer;
  Sess: TGdbSession;
begin
  Binary     := AArgs.Get('binary', '');
  ExtraArgs  := AArgs.Get('args', '');
  WinePrefix := AArgs.Get('wineprefix', '');
  if Binary = '' then
    Exit(MakeTextContent('Error: missing required parameter "binary"'));
  if not FileExists(Binary) then
    Exit(MakeTextContent('Error: binary not found: ' + Binary));
  if not FileExists(WineDbgBin) then
    Exit(MakeTextContent('Error: winedbg not found at ' + WineDbgBin));

  Slot := AllocSlot;
  if Slot < 0 then
    Exit(MakeTextContent('Error: too many active sessions (max '
                         + IntToStr(MaxSessions) + ')'));

  Sess := TGdbSession.Create;
  if not Sess.StartWineDbg(Binary, ExtraArgs, WinePrefix) then
  begin
    Sess.Free;
    Exit(MakeTextContent('Error: failed to launch winedbg'));
  end;

  SID := 'wine_' + IntToStr(GNextID); Inc(GNextID);
  GSlots[Slot].Active  := True;
  GSlots[Slot].ID      := SID;
  GSlots[Slot].Binary  := Binary;
  GSlots[Slot].Session := Sess;
  SessionFileAdd(SID, Sess.Pid, Binary);

  Banner := Sess.WaitForPrompt(PromptTimeoutMs, PromptTickMs);

  Result := MakeTextContent('session_id: ' + SID + #10 +
                            'debugger: winedbg (prompt: ' + Sess.Prompt + ')' + #10 +
                            'wineprefix: ' + WinePrefix + #10 +
                            WithStderrHint(Slot, Banner));
end;

{ Returns True for gdb commands that launch the inferior (run, r, start). }
function IsRunCommand(const ACmd: string): Boolean;
var S: string;
begin
  S := LowerCase(Trim(ACmd));
  Result := (S = 'run') or (S = 'r') or (S = 'start')
         or (Copy(S, 1, 4) = 'run ') or (Copy(S, 1, 2) = 'r ');
end;

function ToolDebugSend(AArgs: TJSONObject): TJSONObject;
var
  SID, Cmd: string;
  Slot, I, Timeout: Integer;
  Cmds: TJSONArray;
  Out_: string;
  Sess: TGdbSession;
begin
  SID := AArgs.Get('session_id', '');
  if SID = '' then
    Exit(MakeTextContent('Error: missing required parameter "session_id"'));
  Slot := FindSlot(SID);
  if Slot < 0 then
    Exit(MakeTextContent('Error: session not found: ' + SID));

  Sess := GSlots[Slot].Session;
  if not Sess.IsRunning then
    Exit(MakeTextContent('Error: gdb for session ' + SID + ' has exited'));

  if AArgs.Find('commands') = nil then
    Exit(MakeTextContent('Error: missing required parameter "commands"'));

  { Per-call hard ceiling for each command's prompt wait. Lets slow commands
    (attach to a big process, expensive symbol lookups) get more headroom
    without changing the default. }
  Timeout := AArgs.Get('timeout_ms', PromptTimeoutMs);
  if Timeout <= 0 then Timeout := PromptTimeoutMs;

  Cmds := AArgs.Arrays['commands'];
  Out_ := '';
  for I := 0 to Cmds.Count - 1 do
  begin
    if not Sess.IsRunning then
    begin
      Out_ := Out_ + #10 + '[gdb exited]';
      Break;
    end;
    Cmd := Cmds.Strings[I];
    { Stamp the run start time before the bytes hit gdb's stdin. }
    if IsRunCommand(Cmd) then
      Sess.NotifyRun;
    Sess.SendLine(Cmd);
    Out_ := Out_ + Sess.WaitForPrompt(Timeout, PromptTickMs);

    { If gdb didn't return to a prompt, it's still busy (or the inferior is
      running). Do NOT fire the remaining commands — they'd pile into gdb's
      stdin and interleave, desyncing every later response. Stop here and hand
      the caller the recovery levers. }
    if (not Sess.LastPromptSeen) and Sess.IsRunning then
    begin
      Out_ := Out_ + LineEnding + LineEnding
        + '[timed out, NOT failed: no ' + Sess.Prompt + ' prompt yet after: '
        + Cmd + ' (waited up to ' + IntToStr(Timeout) + ' ms; returns sooner '
        + 'once output goes quiet). gdb is still busy or the inferior is running.';
      if I < Cmds.Count - 1 then
        Out_ := Out_ + ' The remaining ' + IntToStr(Cmds.Count - 1 - I)
          + ' command(s) in this batch were NOT sent.';
      Out_ := Out_ + LineEnding
        + ' Continue with: debug_wait (block another N ms for the prompt), '
        + 'debug_poll (grab buffered output now), debug_status (check state), '
        + 'or debug_signal SIGINT (interrupt).]';
      Break;
    end;
  end;
  Result := MakeTextContent(WithStderrHint(Slot, Out_));
end;

function ToolDebugWait(AArgs: TJSONObject): TJSONObject;
var
  SID, Out_, Body: string;
  Slot, Timeout: Integer;
  Sess: TGdbSession;
begin
  SID := AArgs.Get('session_id', '');
  if SID = '' then
    Exit(MakeTextContent('Error: missing required parameter "session_id"'));
  Slot := FindSlot(SID);
  if Slot < 0 then
    Exit(MakeTextContent('Error: session not found: ' + SID));

  Sess := GSlots[Slot].Session;
  if not Sess.IsRunning then
    Exit(MakeTextContent('Error: gdb for session ' + SID + ' has exited'));

  Timeout := AArgs.Get('timeout_ms', PromptTimeoutMs);
  if Timeout <= 0 then Timeout := PromptTimeoutMs;

  { Resume waiting for the prompt on a command debug_send left in flight.
    Output buffered by the main loop since then is included. }
  Out_ := Sess.WaitForPrompt(Timeout, PromptTickMs);

  if Sess.LastPromptSeen then
    Body := Out_ + LineEnding + '[reached ' + Sess.Prompt + ' prompt]'
  else if not Sess.IsRunning then
    Body := Out_ + LineEnding + '[gdb exited]'
  else
    Body := Out_ + LineEnding + LineEnding
      + '[still working — not an error. No prompt yet after waiting up to '
      + IntToStr(Timeout) + ' ms (returns sooner once output goes quiet). '
      + 'Call debug_wait again to keep waiting, debug_poll to grab buffered '
      + 'output without blocking, or debug_signal SIGINT to interrupt.]';

  Result := MakeTextContent(WithStderrHint(Slot, Body));
end;

function ToolDebugPoll(AArgs: TJSONObject): TJSONObject;
var
  SID, Body: string;
  Slot, TailN, Total: Integer;
begin
  SID := AArgs.Get('session_id', '');
  if SID = '' then
    Exit(MakeTextContent('Error: missing required parameter "session_id"'));
  Slot := FindSlot(SID);
  if Slot < 0 then
    Exit(MakeTextContent('Error: session not found: ' + SID));
  TailN := AArgs.Get('tail_lines', 0);
  Body  := GSlots[Slot].Session.TakeStdoutAll;
  if Body = '' then
    Body := '[no buffered output]'
  else if TailN > 0 then
  begin
    Total := CountLines(Body);
    Body  := TailLines(Body, TailN);
    if Total > TailN then
      Body := '[truncated to last ' + IntToStr(TailN) + ' of '
              + IntToStr(Total) + ' lines]' + LineEnding + Body;
  end;
  Result := MakeTextContent(WithStderrHint(Slot, Body));
end;

function ToolDebugStderr(AArgs: TJSONObject): TJSONObject;
var
  SID, Body: string;
  Slot, TailN, Total: Integer;
begin
  SID := AArgs.Get('session_id', '');
  if SID = '' then
    Exit(MakeTextContent('Error: missing required parameter "session_id"'));
  Slot := FindSlot(SID);
  if Slot < 0 then
    Exit(MakeTextContent('Error: session not found: ' + SID));
  TailN := AArgs.Get('tail_lines', 0);
  Body  := GSlots[Slot].Session.TakeStderrAll;
  if Body = '' then
    Body := '[stderr buffer empty]'
  else if TailN > 0 then
  begin
    Total := CountLines(Body);
    Body  := TailLines(Body, TailN);
    if Total > TailN then
      Body := '[truncated to last ' + IntToStr(TailN) + ' of '
              + IntToStr(Total) + ' lines]' + LineEnding + Body;
  end;
  Result := MakeTextContent(Body);
end;

function ResolveSignal(const AName: string; out ANum: Integer): Boolean;
var S: string;
begin
  Result := True;
  S := UpperCase(Trim(AName));
  if      S = 'SIGHUP'  then ANum := 1
  else if S = 'SIGINT'  then ANum := 2
  else if S = 'SIGQUIT' then ANum := 3
  else if S = 'SIGKILL' then ANum := 9
  else if S = 'SIGUSR1' then ANum := 10
  else if S = 'SIGUSR2' then ANum := 12
  else if S = 'SIGTERM' then ANum := 15
  else if S = 'SIGSTOP' then ANum := 19
  else if S = 'SIGCONT' then ANum := 18
  else
  begin
    ANum := StrToIntDef(AName, -1);
    Result := ANum > 0;
  end;
end;

function ToolDebugStatus(AArgs: TJSONObject): TJSONObject;
var
  SID, Body, InfText: string;
  Slot: Integer;
  Sess: TGdbSession;
  ElapsedMs, Remaining: Int64;
begin
  SID := AArgs.Get('session_id', '');
  if SID = '' then
    Exit(MakeTextContent('Error: missing required parameter "session_id"'));
  Slot := FindSlot(SID);
  if Slot < 0 then
    Exit(MakeTextContent('Error: session not found: ' + SID));

  Sess := GSlots[Slot].Session;

  if Sess.IsRunning then
    Body := 'gdb: running (pid=' + IntToStr(Sess.Pid) + ')'
  else
    Body := 'gdb: not running';

  InfText   := Sess.InferiorStatusText;
  ElapsedMs := Sess.InferiorElapsedMs;

  Body := Body + #10 + 'inferior: ' + InfText;

  case Sess.InferiorStatus of
    isInfRunning:
      Body := Body + ' | elapsed: ' + IntToStr(ElapsedMs) + ' ms';
    isStopped:
      if ElapsedMs > 0 then
        Body := Body + ' | elapsed at halt: ' + IntToStr(ElapsedMs) + ' ms';
  else
    if ElapsedMs > 0 then
      Body := Body + ' | ran for: ' + IntToStr(ElapsedMs) + ' ms';
  end;

  if Sess.InferiorDetail <> '' then
    Body := Body + ' (' + Sess.InferiorDetail + ')';

  Remaining := Sess.BreakAtRemainingMs;
  if Remaining >= 0 then
    Body := Body + #10 + 'break_at: armed | ' + IntToStr(Remaining) + ' ms remaining'
                       + ' (signal ' + IntToStr(Sess.BreakAtSignal) + ')';

  Result := MakeTextContent(WithStderrHint(Slot, Body));
end;

function ToolDebugBreakAt(AArgs: TJSONObject): TJSONObject;
var
  SID, SigName, Msg, RunArgs: string;
  Slot, SigNum: Integer;
  DelayMs: Int64;
  FromStart: Boolean;
  Sess: TGdbSession;
begin
  SID := AArgs.Get('session_id', '');
  if SID = '' then
    Exit(MakeTextContent('Error: missing required parameter "session_id"'));
  Slot := FindSlot(SID);
  if Slot < 0 then
    Exit(MakeTextContent('Error: session not found: ' + SID));

  DelayMs   := AArgs.Get('delay_ms', Int64(0));
  if DelayMs <= 0 then
    Exit(MakeTextContent('Error: delay_ms must be a positive integer'));

  SigName := AArgs.Get('signal', 'SIGINT');
  if not ResolveSignal(SigName, SigNum) then
    Exit(MakeTextContent('Error: unknown signal "' + SigName + '"'));

  FromStart := AArgs.Get('from_start', False);
  Sess      := GSlots[Slot].Session;

  { Optionally launch the inferior right now before arming the timer. }
  if AArgs.Get('run_now', False) then
  begin
    if not Sess.IsRunning then
      Exit(MakeTextContent('Error: gdb for session ' + SID + ' has exited'));
    RunArgs := AArgs.Get('run_args', '');
    if RunArgs <> '' then
    begin
      Sess.SendLine('set args ' + RunArgs);
      Sess.WaitForPrompt(PromptTimeoutMs, PromptTickMs);
    end;
    Sess.NotifyRun;
    Sess.SendLine('run');
    { Do NOT wait for a prompt here — the inferior is now running and may not
      return to the prompt until it exits or our timer fires. }
  end;

  if FromStart then
  begin
    if not Sess.SetBreakAtFromStart(DelayMs, SigNum) then
      Exit(MakeTextContent('Error: run/r/start has not been sent yet — '
                           + 'from_start=true requires the inferior to have been launched'));
    Msg := 'break_at armed: signal ' + SigName + ' (' + IntToStr(SigNum)
         + ') at ' + IntToStr(DelayMs) + ' ms from program start';
  end
  else
  begin
    Sess.SetBreakAt(DelayMs, SigNum);
    Msg := 'break_at armed: signal ' + SigName + ' (' + IntToStr(SigNum)
         + ') in ' + IntToStr(DelayMs) + ' ms from now';
  end;

  Result := MakeTextContent(Msg);
end;

function ToolDebugSignal(AArgs: TJSONObject): TJSONObject;
var
  SID, SigName: string;
  Slot, SigNum: Integer;
begin
  SID := AArgs.Get('session_id', '');
  if SID = '' then
    Exit(MakeTextContent('Error: missing required parameter "session_id"'));
  Slot := FindSlot(SID);
  if Slot < 0 then
    Exit(MakeTextContent('Error: session not found: ' + SID));

  SigName := AArgs.Get('signal', 'SIGINT');
  if not ResolveSignal(SigName, SigNum) then
    Exit(MakeTextContent('Error: unknown signal "' + SigName
      + '". Use a name (SIGINT, SIGTERM, SIGKILL, SIGUSR1, SIGUSR2, SIGHUP, SIGQUIT, SIGCONT, SIGSTOP) or a positive integer.'));

  GSlots[Slot].Session.SendSignal(SigNum);
  Result := MakeTextContent('Signal ' + SigName + ' (' + IntToStr(SigNum)
                            + ') sent to session ' + SID);
end;

function ToolDebugStop(AArgs: TJSONObject): TJSONObject;
var
  SID: string;
  Slot: Integer;
begin
  SID := AArgs.Get('session_id', '');
  if SID = '' then
    Exit(MakeTextContent('Error: missing required parameter "session_id"'));
  Slot := FindSlot(SID);
  if Slot < 0 then
    Exit(MakeTextContent('Error: session not found: ' + SID));
  GSlots[Slot].Session.Stop;
  FreeAndNil(GSlots[Slot].Session);
  GSlots[Slot].Active := False;
  SessionFileRemove(SID);
  Result := MakeTextContent('session ' + SID + ' stopped');
end;

{ ---- orphans ---- }

procedure ScanOrphanFiles(AFiles: TStringList);
var
  SR: TSearchRec;
  PidPart: string;
  OwnerPid: Integer;
begin
  if FindFirst(SessionFileDir + SessionFilePrefix + '*.txt', faAnyFile, SR) = 0 then
  try
    repeat
      PidPart := Copy(SR.Name,
                      Length(SessionFilePrefix) + 1,
                      Length(SR.Name) - Length(SessionFilePrefix) - 4);
      OwnerPid := StrToIntDef(PidPart, 0);
      if (OwnerPid > 0) and (OwnerPid <> GetProcessID) and
         (FpKill(OwnerPid, 0) <> 0) then
        AFiles.Add(SessionFileDir + SR.Name);
    until FindNext(SR) <> 0;
  finally
    FindClose(SR);
  end;
end;

procedure ReportOrphanFile(const APath: string; AKill: Boolean; var ARep: string);
var
  Lines: TStringList;
  I, Tab1, Tab2: Integer;
  Line, SID, Bin: string;
  Pid: Integer;
begin
  Lines := TStringList.Create;
  try
    Lines.LoadFromFile(APath);
    for I := 0 to Lines.Count - 1 do
    begin
      Line := Lines[I];
      Tab1 := Pos(#9, Line); if Tab1 = 0 then Continue;
      Tab2 := Tab1 + Pos(#9, Copy(Line, Tab1 + 1, MaxInt));
      if Tab2 = Tab1 then Continue;
      SID := Copy(Line, 1, Tab1 - 1);
      Pid := StrToIntDef(Copy(Line, Tab1 + 1, Tab2 - Tab1 - 1), 0);
      Bin := Copy(Line, Tab2 + 1, MaxInt);
      if IsGdbProcess(Pid) then
      begin
        if AKill then
        begin
          FpKill(Pid, 15);
          ARep := ARep + 'Killed ' + SID + ' (pid=' + IntToStr(Pid) + ')' + #10;
        end
        else
          ARep := ARep + SID + '  pid=' + IntToStr(Pid)
                       + '  binary=' + Bin + '  [ALIVE]' + #10;
      end
      else if (Pid > 0) and (FpKill(Pid, 0) = 0) then
        ARep := ARep + SID + '  pid=' + IntToStr(Pid)
                     + '  [pid exists but not gdb — skipped]' + #10
      else
        ARep := ARep + SID + '  pid=' + IntToStr(Pid)
                     + '  binary=' + Bin + '  [gone]' + #10;
    end;
  finally
    Lines.Free;
  end;
end;

function ToolListOrphans(AArgs: TJSONObject): TJSONObject;
var Files: TStringList; I: Integer; Report: string;
begin
  Files := TStringList.Create;
  try
    ScanOrphanFiles(Files);
    if Files.Count = 0 then Exit(MakeTextContent('No orphan session files found.'));
    Report := '';
    for I := 0 to Files.Count - 1 do
      ReportOrphanFile(Files[I], False, Report);
    if Report = '' then Report := 'No orphaned gdb processes found.';
    Result := MakeTextContent(Report);
  finally
    Files.Free;
  end;
end;

function ToolKillOrphans(AArgs: TJSONObject): TJSONObject;
var Files: TStringList; I: Integer; Report: string;
begin
  Files := TStringList.Create;
  try
    ScanOrphanFiles(Files);
    if Files.Count = 0 then Exit(MakeTextContent('No orphan session files found.'));
    Report := '';
    for I := 0 to Files.Count - 1 do
    begin
      ReportOrphanFile(Files[I], True, Report);
      DeleteFile(Files[I]);
    end;
    if Report = '' then Report := 'Nothing to kill.';
    Result := MakeTextContent(Report);
  finally
    Files.Free;
  end;
end;

{ ---------- tool schema ---------- }

function StrProp(const ADesc: string): TJSONObject;
begin
  Result := TJSONObject.Create;
  Result.Add('type', 'string');
  Result.Add('description', ADesc);
end;

function BoolProp(const ADesc: string): TJSONObject;
begin
  Result := TJSONObject.Create;
  Result.Add('type', 'boolean');
  Result.Add('description', ADesc);
end;

function IntProp(const ADesc: string): TJSONObject;
begin
  Result := TJSONObject.Create;
  Result.Add('type', 'integer');
  Result.Add('description', ADesc);
end;

function StrArrayProp(const ADesc: string): TJSONObject;
var Items: TJSONObject;
begin
  Items := TJSONObject.Create;
  Items.Add('type', 'string');
  Result := TJSONObject.Create;
  Result.Add('type', 'array');
  Result.Add('items', Items);
  Result.Add('description', ADesc);
end;

function MakeTool(const AName, ADesc: string; AProps: TJSONObject;
                  ARequired: TJSONArray): TJSONObject;
var Schema: TJSONObject;
begin
  Schema := TJSONObject.Create;
  Schema.Add('type', 'object');
  Schema.Add('properties', AProps);
  Schema.Add('required', ARequired);
  Result := TJSONObject.Create;
  Result.Add('name', AName);
  Result.Add('description', ADesc);
  Result.Add('inputSchema', Schema);
end;

function BuildToolsList: TJSONArray;
var
  Tools: TJSONArray;
  Props: TJSONObject;
  Req:   TJSONArray;
begin
  Tools := TJSONArray.Create;

  { debug_start }
  Props := TJSONObject.Create;
  Props.Add('binary', StrProp('Absolute path to the binary to debug'));
  Props.Add('args',   StrProp('Optional arguments passed to the debugged binary via "set args"'));
  Req := TJSONArray.Create; Req.Add('binary');
  Tools.Add(MakeTool('debug_start',
    'Launch gdb on a binary and return a session_id. Output up to the first '
    + '"(gdb) " prompt is included as a banner. If the binary writes to stderr '
    + 'during startup, a hint is appended pointing at debug_stderr.',
    Props, Req));

  { winedbg_start }
  Props := TJSONObject.Create;
  Props.Add('binary',     StrProp('Absolute path to the Windows binary to debug under Wine'));
  Props.Add('args',       StrProp('Optional arguments passed to the debugged binary (space-separated, appended to winedbg command line)'));
  Props.Add('wineprefix', StrProp('Optional WINEPREFIX to use (e.g. "/home/user/.wine"). Empty inherits the server''s env.'));
  Req := TJSONArray.Create; Req.Add('binary');
  Tools.Add(MakeTool('winedbg_start',
    'Launch winedbg on a Windows binary and return a session_id. The session uses '
    + 'the "Wine-dbg>" prompt for halt detection. Use the same debug_send / debug_poll / '
    + 'debug_status / debug_signal / debug_stop tools as a gdb session — they detect '
    + 'the prompt per-session. Note: winedbg''s command set differs from gdb (no '
    + '"set args"; many commands have different names).',
    Props, Req));

  { debug_send }
  Props := TJSONObject.Create;
  Props.Add('session_id', StrProp('Session ID returned by debug_start or winedbg_start'));
  Props.Add('commands',   StrArrayProp('Ordered gdb commands (e.g. "break main", "run", "next", "print x", "continue", "bt")'));
  Props.Add('timeout_ms', IntProp('Optional hard ceiling (ms) to wait for each command''s '
    + '"(gdb) " prompt. Default 10000. Raise it for slow commands like "attach". A command '
    + 'that goes quiet for ~3 s returns sooner regardless.'));
  Req := TJSONArray.Create; Req.Add('session_id'); Req.Add('commands');
  Tools.Add(MakeTool('debug_send',
    'Send an ordered list of gdb commands. Each is sent and drained up to the '
    + 'next "(gdb) " prompt before the next is issued. Returns concatenated output. '
    + 'If a command does not return to the prompt within the timeout (gdb still busy '
    + 'or inferior running), the batch stops there and the response explains how to '
    + 'recover (debug_status / debug_poll / debug_signal). If stderr buffered any '
    + 'bytes, a hint is appended.',
    Props, Req));

  { debug_wait }
  Props := TJSONObject.Create;
  Props.Add('session_id', StrProp('Session ID'));
  Props.Add('timeout_ms', IntProp('Hard ceiling (ms) to block waiting for the "(gdb) " prompt '
    + 'this call. Default 10000. Returns sooner once output goes quiet.'));
  Req := TJSONArray.Create; Req.Add('session_id');
  Tools.Add(MakeTool('debug_wait',
    'Resume waiting for the "(gdb) " prompt after a debug_send that timed out '
    + '(command still running). Blocks up to timeout_ms, streaming any output '
    + 'produced meanwhile into the result, and reports whether the prompt was '
    + 'reached. A "timed out" result is NOT an error — call debug_wait again to '
    + 'keep waiting, or debug_signal SIGINT to interrupt. Use debug_poll instead '
    + 'to grab buffered output without blocking.',
    Props, Req));

  { debug_poll }
  Props := TJSONObject.Create;
  Props.Add('session_id', StrProp('Session ID'));
  Props.Add('tail_lines', IntProp('If > 0, return only the last N lines of buffered stdout. '
    + 'A truncation header is prepended when lines are omitted. Default: 0 (return all).'));
  Req := TJSONArray.Create; Req.Add('session_id');
  Tools.Add(MakeTool('debug_poll',
    'Return any stdout that has buffered up since the last call (e.g. output '
    + 'from a long-running inferior). Does not send a command. Clears the buffer. '
    + 'When stderr is available, the response includes a hint with the line count.',
    Props, Req));

  { debug_stderr }
  Props := TJSONObject.Create;
  Props.Add('session_id', StrProp('Session ID'));
  Props.Add('tail_lines', IntProp('If > 0, return only the last N lines of buffered stderr. '
    + 'A truncation header is prepended when lines are omitted. Default: 0 (return all).'));
  Req := TJSONArray.Create; Req.Add('session_id');
  Tools.Add(MakeTool('debug_stderr',
    'Return and clear the buffered stderr for the session. Call this when '
    + 'a debug_send / debug_poll response includes the "[stderr available (N lines)]" hint.',
    Props, Req));

  { debug_status }
  Props := TJSONObject.Create;
  Props.Add('session_id', StrProp('Session ID'));
  Req := TJSONArray.Create; Req.Add('session_id');
  Tools.Add(MakeTool('debug_status',
    'Return the current status of a session: whether gdb is alive, whether the '
    + 'inferior is running/exited/crashed, and how long it has been (or was) running '
    + 'in milliseconds. Also reports any armed break_at timer with ms remaining.',
    Props, Req));

  { debug_break_at }
  Props := TJSONObject.Create;
  Props.Add('session_id', StrProp('Session ID'));
  Props.Add('delay_ms',   IntProp('Send the signal after this many milliseconds. Must be > 0.'));
  Props.Add('from_start', BoolProp('If true, delay_ms is measured from when the run/r/start '
    + 'command was sent (program start). If false (default), it is measured from now.'));
  Props.Add('run_now',    BoolProp('If true, send "run" to gdb immediately before arming the '
    + 'timer. Useful for arming a break and launching in one call. Default: false.'));
  Props.Add('run_args',   StrProp('Arguments to pass to the inferior via "set args" when '
    + 'run_now=true. Ignored if run_now=false.'));
  Props.Add('signal',     StrProp('Signal to send when the timer fires. Same names/integers as '
    + 'debug_signal. Defaults to SIGINT.'));
  Req := TJSONArray.Create; Req.Add('session_id'); Req.Add('delay_ms');
  Tools.Add(MakeTool('debug_break_at',
    'Arm a timer that sends a signal (default SIGINT) to the gdb process after delay_ms '
    + 'milliseconds. With from_start=false (default) the countdown starts now; with '
    + 'from_start=true the deadline is measured from when run/r/start was sent. '
    + 'Set run_now=true to launch the inferior and arm the timer in one call — '
    + 'from_start=true is most useful here. Timer fires on every pump tick (~10 ms '
    + 'granularity). Use debug_status to check remaining time, debug_poll to collect output.',
    Props, Req));

  { debug_signal }
  Props := TJSONObject.Create;
  Props.Add('session_id', StrProp('Session ID'));
  Props.Add('signal', StrProp('Signal to send: name (SIGINT, SIGTERM, SIGKILL, SIGUSR1, SIGUSR2, SIGHUP, SIGQUIT, SIGCONT, SIGSTOP) or positive integer. Defaults to SIGINT.'));
  Req := TJSONArray.Create; Req.Add('session_id');
  Tools.Add(MakeTool('debug_signal',
    'Send a POSIX signal to the gdb process. SIGINT (the default) interrupts a '
    + 'running inferior and returns control to the gdb prompt — equivalent to '
    + 'pressing Ctrl+C in a terminal. After sending, call debug_poll to collect '
    + 'the output gdb emits after the interrupt.',
    Props, Req));

  { debug_stop }
  Props := TJSONObject.Create;
  Props.Add('session_id', StrProp('Session ID'));
  Req := TJSONArray.Create; Req.Add('session_id');
  Tools.Add(MakeTool('debug_stop',
    'Terminate the gdb process and free the session.',
    Props, Req));

  { list_orphans }
  Tools.Add(MakeTool('list_orphans',
    'List gdb processes left over from a previous server run (server crashed '
    + 'while sessions were active). Only reports processes confirmed as gdb '
    + 'via /proc/<pid>/cmdline.',
    TJSONObject.Create, TJSONArray.Create));

  { kill_orphans }
  Tools.Add(MakeTool('kill_orphans',
    'Terminate gdb processes left over from previous server runs. Refuses to '
    + 'kill any pid whose /proc cmdline does not contain ' + GdbBin + '.',
    TJSONObject.Create, TJSONArray.Create));

  Result := Tools;
end;

{ ---------- dispatch ---------- }

procedure HandleToolsCall(AId: TJSONData; AParams: TJSONObject);
var
  Name_: string;
  Args:  TJSONObject;
  TmpArgs: Boolean;
  Res: TJSONObject;
begin
  Name_   := AParams.Get('name', '');
  TmpArgs := False;
  if AParams.Find('arguments') is TJSONObject then
    Args := AParams.Objects['arguments']
  else
  begin
    Args := TJSONObject.Create;
    TmpArgs := True;
  end;
  try
    if      Name_ = 'winedbg_start' then Res := ToolWineDbgStart(Args)
    else if Name_ = 'debug_status'  then Res := ToolDebugStatus(Args)
    else if Name_ = 'debug_break_at' then Res := ToolDebugBreakAt(Args)
    else if Name_ = 'debug_start'   then Res := ToolDebugStart(Args)
    else if Name_ = 'debug_send'    then Res := ToolDebugSend(Args)
    else if Name_ = 'debug_wait'    then Res := ToolDebugWait(Args)
    else if Name_ = 'debug_poll'    then Res := ToolDebugPoll(Args)
    else if Name_ = 'debug_stderr'  then Res := ToolDebugStderr(Args)
    else if Name_ = 'debug_signal'  then Res := ToolDebugSignal(Args)
    else if Name_ = 'debug_stop'    then Res := ToolDebugStop(Args)
    else if Name_ = 'list_orphans'  then Res := ToolListOrphans(Args)
    else if Name_ = 'kill_orphans'  then Res := ToolKillOrphans(Args)
    else begin
      SendError(AId, -32601, 'Tool not found: ' + Name_);
      Exit;
    end;
    SendResult(AId, Res);
  finally
    if TmpArgs then Args.Free;
  end;
end;

procedure Dispatch(const ALine: string);
var
  P: TJSONParser;
  D: TJSONData;
  Obj, Params, ServerInfo, Caps, ToolsCap, ResultObj: TJSONObject;
  Method: string;
  IdNode: TJSONData;
begin
  try
    P := TJSONParser.Create(ALine, [joUTF8]);
    try D := P.Parse; finally P.Free; end;
  except
    on E: Exception do
    begin
      SendError(nil, -32700, 'Parse error: ' + E.Message);
      Exit;
    end;
  end;

  IdNode := nil;
  try
    if not (D is TJSONObject) then
    begin
      SendError(nil, -32600, 'Invalid Request');
      Exit;
    end;
    Obj    := TJSONObject(D);
    Method := Obj.Get('method', '');
    IdNode := Obj.Find('id');
    if Obj.Find('params') is TJSONObject then
      Params := Obj.Objects['params']
    else
      Params := nil;

    try

    if Method = 'initialize' then
    begin
      ToolsCap   := TJSONObject.Create;
      Caps       := TJSONObject.Create;
      Caps.Add('tools', ToolsCap);
      ServerInfo := TJSONObject.Create;
      ServerInfo.Add('name', 'gdb-mcp');
      ServerInfo.Add('version', '1.0.0');
      ResultObj  := TJSONObject.Create;
      ResultObj.Add('protocolVersion', '2024-11-05');
      ResultObj.Add('capabilities', Caps);
      ResultObj.Add('serverInfo', ServerInfo);
      SendResult(IdNode, ResultObj);
    end
    else if Method = 'tools/list' then
    begin
      ResultObj := TJSONObject.Create;
      ResultObj.Add('tools', BuildToolsList);
      SendResult(IdNode, ResultObj);
    end
    else if Method = 'tools/call' then
    begin
      if Params = nil then
        SendError(IdNode, -32602, 'Missing params')
      else
        HandleToolsCall(IdNode, Params);
    end
    else if Method = 'notifications/initialized' then
      { no response }
    else if (Method <> '') and (IdNode <> nil) then
      SendError(IdNode, -32601, 'Method not found: ' + Method);

    except
      on E: Exception do
      begin
        WriteLn(StdErr, '[gdb-mcp] handler ', E.ClassName, ': ', E.Message);
        if IdNode <> nil then
          SendError(IdNode, -32000, E.ClassName + ': ' + E.Message);
      end;
    end;
  finally
    D.Free;
  end;
end;

{ ---------- main loop ---------- }

procedure Cleanup;
var I: Integer;
begin
  for I := 0 to High(GSlots) do
    if GSlots[I].Active and (GSlots[I].Session <> nil) then
    begin
      GSlots[I].Session.Stop;
      GSlots[I].Session.Free;
      GSlots[I].Session := nil;
      GSlots[I].Active  := False;
    end;
  if FileExists(GSessionFile) then DeleteFile(GSessionFile);
end;

var
  Line: string;
  I: Integer;
begin
  SetLength(GSlots, MaxSessions);
  for I := 0 to High(GSlots) do
  begin
    GSlots[I].Active  := False;
    GSlots[I].Session := nil;
  end;
  GSessionFile := SessionFileDir + SessionFilePrefix
                + IntToStr(GetProcessID) + '.txt';

  { Don't let a broken stdout/stdin pipe (Claude disconnects, or a child
    debugger closes its stdin) kill the server. EPipe will surface as an
    exception we can catch instead. }
  FpSignal(SIGPIPE, SignalHandler(SIG_IGN));

  try
    while True do
    begin
      try
        Line := TryReadLine;
        if Line = #0 + 'EOF' then Break;
        if Line = '' then
        begin
          PumpAll;
          Sleep(IdleTickMs);
          Continue;
        end;
        if Trim(Line) <> '' then
          Dispatch(Line);
      except
        on E: Exception do
          { Survive any handler-level exception (bad JSON, broken pipe to a
            child debugger, malformed gdb output, etc.). Log to stderr so
            the failure is visible without taking the server down. }
          WriteLn(StdErr, '[gdb-mcp] unhandled ', E.ClassName, ': ', E.Message);
      end;
    end;
  finally
    Cleanup;
  end;
end.
