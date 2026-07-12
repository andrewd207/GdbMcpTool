// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026, Andrew Haines
unit uGdbSession;

{
  TGdbSession — stateful wrapper around a gdb subprocess.

  Uses FPC's TProcess with poUsePipes. stdout and stderr are kept on
  SEPARATE pipes so we can buffer them independently. NumBytesAvailable
  on each pipe is used for non-blocking drains.

  The MCP server's main loop calls Pump() on every active session every
  few milliseconds so output from running inferiors (e.g. between gdb
  prompts during `continue`) accumulates in the buffers and isn't lost.

  Buffer model:
    - FStdoutBuf accumulates raw bytes read from gdb's stdout.
    - FStderrBuf accumulates raw bytes read from gdb's stderr.
    - TakeStdoutThroughPrompt strips and returns everything up to and
      including the trailing "(gdb) " prompt, leaving any later bytes in
      the buffer (rare but possible if output races a new prompt).
    - TakeStdoutAll / TakeStderrAll return the full buffer and clear it,
      for the `debug_poll` and `debug_stderr` tools.

  Inferior timing:
    - NotifyRun is called by Main.pas immediately before SendLine when the
      command is "run", "r", or "start". This is the zero point for elapsed
      time and for debug_break_at's from_start mode.
    - ScanOutput inspects each batch of gdb stdout for stop events only
      ("exited", "received signal", "[Inferior ... terminated]").
    - FInfStartTick / FInfEndTick are GetTickCount64 timestamps (ms).
    - FBreakAtTick: when non-zero, Pump sends the configured signal to gdb
      as soon as the tick count passes the threshold — this is how
      debug_break_at works in the single-threaded pump loop.
}

interface

uses
  SysUtils, Classes, Process, Pipes, BaseUnix;

type
  TDebuggerKind = (dkGdb, dkWineDbg);

  TInferiorStatus = (
    isNotStarted,    { run has never been issued }
    isInfRunning,    { inferior is currently executing }
    isStopped,       { halted at (gdb) prompt — breakpoint, SIGINT, single-step, etc. }
    isExitedOk,      { exited normally (code 0 or explicit "normally") }
    isExitedErr,     { exited with non-zero code }
    isCrashed,       { received fatal signal (SIGSEGV, SIGABRT, etc.) }
    isTerminated     { killed / terminated by other means }
  );

  TGdbSession = class
  private
    FProc:        TProcess;
    FStdoutBuf:   string;
    FStderrBuf:   string;
    FKind:        TDebuggerKind;
    FPrompt:      string;   { e.g. "(gdb) " or "Wine-dbg>" — buffer-suffix match }

    FInfStatus:   TInferiorStatus;
    FInfStartTick: QWord;   { GetTickCount64 when inferior last started }
    FInfEndTick:  QWord;    { GetTickCount64 when inferior stopped (0 if running) }
    FInfDetail:   string;   { e.g. "exited with code 1", "received signal SIGSEGV" }

    FBreakAtTick:   QWord;    { send signal when tick >= this; 0 = disabled }
    FBreakAtSignal: Integer;  { signal to send when break fires }

    FLastPromptSeen: Boolean; { did the most recent WaitForPrompt end on a prompt? }

    procedure DrainPipe(AStream: TInputPipeStream; var ABuf: string);
    procedure ScanOutput(const AOut: string);
    procedure CheckBreakAt;
  public
    constructor Create;
    destructor  Destroy; override;

    { Launch `gdb -q --interpreter=console <binary>` (or similar).
      Returns True on success. ExtraArgs is appended after the binary. }
    function  Start(const ABinary, AExtraArgs: string): Boolean;

    { Launch `winedbg <binary> <args...>` with optional WINEPREFIX env override.
      Empty AWinePrefix inherits the server's env. }
    function  StartWineDbg(const ABinary, AExtraArgs, AWinePrefix: string): Boolean;

    function  Kind: TDebuggerKind;
    function  Prompt: string;

    { Read whatever stdout/stderr bytes are currently available
      (non-blocking), append to buffers, scan for inferior state changes,
      and fire the break-at timer if armed. }
    procedure Pump;

    { Send a command line (newline appended). }
    procedure SendLine(const ALine: string);

    { Pump in a tight loop until "(gdb) " appears at the end of the
      stdout buffer OR until TimeoutMs has elapsed with no new bytes.
      Returns everything that was in the stdout buffer up to (and
      excluding) that trailing prompt. Any bytes past the prompt remain
      in the buffer. TickMs is the inner sleep granularity.

      Two independent bounds keep this from ever wedging the caller:
        - an IDLE bound (min(TimeoutMs, IdleCapMs)): if gdb stops
          producing output for this long without a prompt, give up.
        - a HARD wall-clock ceiling (TimeoutMs): even if gdb streams
          output continuously (e.g. `attach` loading symbols for a huge
          process), never block longer than this.
      LastPromptSeen reports whether it actually ended on a prompt. }
    function  WaitForPrompt(TimeoutMs, TickMs: Integer): string;

    { True iff the most recent WaitForPrompt returned because the prompt
      appeared (rather than timing out or the process dying). Callers use
      this to avoid firing further commands into a still-busy gdb. }
    function  LastPromptSeen: Boolean;

    { Drain and return the entire stdout buffer (clearing it). }
    function  TakeStdoutAll: string;

    { Drain and return the entire stderr buffer (clearing it). }
    function  TakeStderrAll: string;

    function  HasStderr: Boolean;
    function  StderrLineCount: Integer;

    function  IsRunning: Boolean;
    function  Pid: Integer;

    { Send a POSIX signal to the gdb process (e.g. SIGINT=2 to interrupt the
      running inferior — equivalent to pressing Ctrl+C in a terminal). }
    procedure SendSignal(ASignNum: Integer);

    { Inferior timing / status. }
    { Call immediately before SendLine when the command is run/r/start.
      Records the precise send time as the inferior's t=0. }
    procedure NotifyRun;
    function  InferiorStatus: TInferiorStatus;
    function  InferiorStatusText: string;
    { Elapsed ms while running, or total run time if already stopped; 0 if never started. }
    function  InferiorElapsedMs: Int64;
    function  InferiorDetail: string;

    { Schedule a signal to gdb after ADelayMs milliseconds from now.
      Pass 0 to cancel a pending break. }
    procedure SetBreakAt(ADelayMs: Int64; ASignal: Integer = 2);
    { Schedule a signal at AOffsetMs ms after the inferior's run command was sent.
      Returns False (and does nothing) if run has not been issued yet. }
    function  SetBreakAtFromStart(AOffsetMs: Int64; ASignal: Integer = 2): Boolean;
    { Ms remaining until the scheduled break; -1 if none armed. }
    function  BreakAtRemainingMs: Int64;
    function  BreakAtSignal: Integer;

    procedure Stop;
  end;

implementation

const
  { WaitForPrompt returns after this long WITHOUT new output even if the
    hard ceiling is larger — a quiet gdb has almost certainly finished (or
    is stuck on something we can't see). Keeps the common case snappy while
    the hard ceiling absorbs legitimately slow, chatty commands. }
  IdleCapMs = 3000;

  { SendLine polls gdb's stdin for writability before each write so a full
    pipe (gdb wedged in the kernel and not draining stdin) can never block
    the single-threaded server. If stdin stays unwritable this long, we give
    up on the write; the caller sees no prompt come back and surfaces that. }
  WriteTimeoutMs = 2000;
  WriteTickMs    = 50;

constructor TGdbSession.Create;
begin
  inherited Create;
  FProc         := nil;
  FStdoutBuf    := '';
  FStderrBuf    := '';
  FInfStatus    := isNotStarted;
  FInfStartTick := 0;
  FInfEndTick   := 0;
  FInfDetail    := '';
  FBreakAtTick   := 0;
  FBreakAtSignal := 2;
  FLastPromptSeen := False;
  FKind          := dkGdb;
  FPrompt        := '(gdb) ';
end;

function TGdbSession.Kind: TDebuggerKind;
begin
  Result := FKind;
end;

function TGdbSession.Prompt: string;
begin
  Result := FPrompt;
end;

destructor TGdbSession.Destroy;
begin
  Stop;
  inherited Destroy;
end;

function TGdbSession.Start(const ABinary, AExtraArgs: string): Boolean;
begin
  Result := False;
  if FProc <> nil then Exit;

  FProc := TProcess.Create(nil);
  FProc.Executable := '/usr/bin/gdb';
  FProc.Parameters.Add('-q');
  FProc.Parameters.Add('--interpreter=console');
  FProc.Parameters.Add('--');
  FProc.Parameters.Add(ABinary);
  { Inferior args are set by the caller via `set args` after launch, not
    via gdb's argv — leaves AExtraArgs unused here intentionally. }
  if AExtraArgs = '' then ;

  FProc.Options := [poUsePipes, poNoConsole];
  try
    FProc.Execute;
  except
    on E: Exception do
    begin
      FreeAndNil(FProc);
      Exit;
    end;
  end;
  Result := True;
end;

function TGdbSession.StartWineDbg(const ABinary, AExtraArgs, AWinePrefix: string): Boolean;
var
  I: Integer;
  EnvName, EnvVal: string;
  ArgList: TStringList;
begin
  Result := False;
  if FProc <> nil then Exit;

  FKind   := dkWineDbg;
  FPrompt := 'Wine-dbg>';

  FProc := TProcess.Create(nil);
  FProc.Executable := '/usr/bin/winedbg';
  FProc.Parameters.Add(ABinary);
  if AExtraArgs <> '' then
  begin
    { Split args on whitespace; quoted args aren't preserved — caller can
      pre-quote if needed. }
    ArgList := TStringList.Create;
    try
      ArgList.Delimiter     := ' ';
      ArgList.StrictDelimiter := False;
      ArgList.DelimitedText := AExtraArgs;
      for I := 0 to ArgList.Count - 1 do
        if ArgList[I] <> '' then FProc.Parameters.Add(ArgList[I]);
    finally
      ArgList.Free;
    end;
  end;

  { Copy parent env, then override / add WINEPREFIX if requested. }
  if AWinePrefix <> '' then
  begin
    for I := 1 to GetEnvironmentVariableCount do
    begin
      EnvVal  := GetEnvironmentString(I);
      EnvName := Copy(EnvVal, 1, Pos('=', EnvVal) - 1);
      if SameText(EnvName, 'WINEPREFIX') then Continue;
      FProc.Environment.Add(EnvVal);
    end;
    FProc.Environment.Add('WINEPREFIX=' + AWinePrefix);
  end;

  FProc.Options := [poUsePipes, poNoConsole];
  try
    FProc.Execute;
  except
    on E: Exception do
    begin
      FreeAndNil(FProc);
      Exit;
    end;
  end;
  Result := True;
end;

procedure TGdbSession.DrainPipe(AStream: TInputPipeStream; var ABuf: string);
const
  ChunkMax = 4096;
var
  Avail, N, Old: Integer;
  Buf: array[0..ChunkMax - 1] of Byte;
begin
  if AStream = nil then Exit;
  while True do
  begin
    Avail := AStream.NumBytesAvailable;
    if Avail <= 0 then Break;
    if Avail > ChunkMax then Avail := ChunkMax;
    N := AStream.Read(Buf, Avail);
    if N <= 0 then Break;
    Old := Length(ABuf);
    SetLength(ABuf, Old + N);
    Move(Buf[0], ABuf[Old + 1], N);
  end;
end;

{ Inspect AOut (a fresh batch of gdb stdout) for inferior stop events. }
procedure TGdbSession.ScanOutput(const AOut: string);

  function Has(const Sub: string): Boolean;
  begin
    Result := Pos(Sub, AOut) > 0;
  end;

  procedure MarkStopped(AStatus: TInferiorStatus; const ADetail: string);
  begin
    if not (FInfStatus in [isInfRunning, isStopped, isNotStarted]) then Exit;
    FInfStatus   := AStatus;
    FInfEndTick  := GetTickCount64;
    if FInfStartTick = 0 then FInfStartTick := FInfEndTick;
    FInfDetail   := ADetail;
    FBreakAtTick := 0;
  end;

begin
  if AOut = '' then Exit;

  { "[Inferior N (process PID) exited normally]" }
  if Has('exited normally') then
    MarkStopped(isExitedOk, 'exited normally')

  { "[Inferior N (process PID) exited with code N]" }
  else if Has('exited with code') then
    MarkStopped(isExitedErr, 'exited with non-zero code')

  { "Program received signal SIGSEGV", "Program received signal SIGABRT", etc. }
  else if Has('Program received signal SIG') then
  begin
    if Has('SIGINT') then
      { SIGINT from our break-at or debug_signal — treat as a normal stop, not a crash }
      MarkStopped(isTerminated, 'interrupted by signal')
    else
      MarkStopped(isCrashed, 'crashed (received signal)')
  end

  { "[Inferior N (process PID) terminated]" — killed externally }
  else if Has('[Inferior') and Has('terminated]') then
    MarkStopped(isTerminated, 'terminated');
end;

procedure TGdbSession.CheckBreakAt;
begin
  if FBreakAtTick = 0 then Exit;
  if FInfStatus <> isInfRunning then
  begin
    FBreakAtTick := 0;
    Exit;
  end;
  if GetTickCount64 >= FBreakAtTick then
  begin
    FpKill(FProc.ProcessID, FBreakAtSignal);
    FBreakAtTick := 0;
  end;
end;

procedure TGdbSession.Pump;
var
  OldStdout: Integer;
  NewOut: string;
begin
  if FProc = nil then Exit;
  OldStdout := Length(FStdoutBuf);
  DrainPipe(FProc.Output, FStdoutBuf);
  DrainPipe(FProc.Stderr, FStderrBuf);
  if Length(FStdoutBuf) > OldStdout then
  begin
    { Scan new bytes for exit/crash patterns. }
    NewOut := Copy(FStdoutBuf, OldStdout + 1, Length(FStdoutBuf) - OldStdout);
    ScanOutput(NewOut);

    { If the buffer now ends with the debugger's prompt and the inferior was
      running, it has halted (breakpoint, SIGINT, single-step, etc.) — freeze
      the timer. }
    if (FInfStatus = isInfRunning) and
       (Length(FStdoutBuf) >= Length(FPrompt)) and
       (Copy(FStdoutBuf, Length(FStdoutBuf) - Length(FPrompt) + 1, Length(FPrompt)) = FPrompt) then
    begin
      FInfStatus   := isStopped;
      FInfEndTick  := GetTickCount64;
      if FInfStartTick = 0 then FInfStartTick := FInfEndTick;
      FInfDetail   := 'halted at prompt';
      FBreakAtTick := 0;
    end;
  end;
  CheckBreakAt;
end;

procedure TGdbSession.SendLine(const ALine: string);
var
  Line: string;
  FdH: THandle;
  PFD: TPollFd;
  StartTick: QWord;
  Total, N: Integer;
begin
  if (FProc = nil) or (FProc.Input = nil) then Exit;
  if not FProc.Running then Exit;
  Line := ALine + LineEnding;
  FdH  := FProc.Input.Handle;
  Total := 0;
  StartTick := GetTickCount64;

  { Bounded, poll-gated write. We never issue a blocking write(): a wedged
    gdb (e.g. parked in a ptrace attach) that has stopped draining its stdin
    would otherwise fill the pipe and block the whole server here. POLLOUT
    guarantees room for at least PIPE_BUF bytes, and our lines are tiny, so
    the FpWrite below cannot block once poll reports writable. If stdin never
    becomes writable within WriteTimeoutMs we give up silently — the caller
    sees no prompt return and surfaces a sensible error to the MCP client. }
  while Total < Length(Line) do
  begin
    if not FProc.Running then Exit;
    if GetTickCount64 - StartTick >= QWord(WriteTimeoutMs) then Exit;

    PFD.fd      := FdH;
    PFD.events  := POLLOUT;
    PFD.revents := 0;
    if FpPoll(@PFD, 1, WriteTickMs) <= 0 then Continue;   { not writable yet — retry within budget }
    if (PFD.revents and (POLLERR or POLLHUP or POLLNVAL)) <> 0 then Exit;
    if (PFD.revents and POLLOUT) = 0 then Continue;

    N := FpWrite(FdH, Line[Total + 1], Length(Line) - Total);
    if N < 0 then Exit;     { EPIPE / error — caller detects death via IsRunning }
    if N = 0 then Exit;
    Inc(Total, N);
  end;
end;

function TGdbSession.WaitForPrompt(TimeoutMs, TickMs: Integer): string;
var
  StartTick, LastProgress, Now_: QWord;
  IdleMs, PromptPos, BeforeLen: Integer;
begin
  Result          := '';
  FLastPromptSeen := False;
  if TickMs <= 0 then TickMs := 5;
  if TimeoutMs < 0 then TimeoutMs := 0;

  { Idle bound: give up if gdb goes quiet this long without a prompt.
    Capped so the common case stays snappy even when a caller passes a large
    hard ceiling for a legitimately slow command. }
  IdleMs := TimeoutMs;
  if IdleMs > IdleCapMs then IdleMs := IdleCapMs;

  StartTick    := GetTickCount64;
  LastProgress := StartTick;

  while True do
  begin
    BeforeLen := Length(FStdoutBuf);
    Pump;

    { Look for the prompt at the very end of the buffer. }
    if Length(FStdoutBuf) >= Length(FPrompt) then
    begin
      PromptPos := Length(FStdoutBuf) - Length(FPrompt) + 1;
      if Copy(FStdoutBuf, PromptPos, Length(FPrompt)) = FPrompt then
      begin
        Result     := Copy(FStdoutBuf, 1, PromptPos - 1);
        FStdoutBuf := Copy(FStdoutBuf,
                          PromptPos + Length(FPrompt),
                          Length(FStdoutBuf));
        FLastPromptSeen := True;
        Exit;
      end;
    end;

    { Process died? Return whatever we have. }
    if not IsRunning then
    begin
      Result     := FStdoutBuf;
      FStdoutBuf := '';
      Exit;
    end;

    Now_ := GetTickCount64;
    if Length(FStdoutBuf) > BeforeLen then
      LastProgress := Now_;

    { Hard wall-clock ceiling: never block longer than this, even if gdb
      streams output continuously (e.g. attach loading symbols) — this is
      what stops a busy inferior from wedging the single-threaded server. }
    if Now_ - StartTick >= QWord(TimeoutMs) then Break;
    { Idle bound: output has gone quiet without ever reaching a prompt. }
    if Now_ - LastProgress >= QWord(IdleMs) then Break;

    { Only sleep when nothing new arrived; keep draining while output flows. }
    if Length(FStdoutBuf) = BeforeLen then
      Sleep(TickMs);
  end;

  { Timed out (idle or hard cap) without a prompt — flush what we have so the
    caller still sees it. FLastPromptSeen stays False. }
  Result     := FStdoutBuf;
  FStdoutBuf := '';
end;

function TGdbSession.LastPromptSeen: Boolean;
begin
  Result := FLastPromptSeen;
end;

function TGdbSession.TakeStdoutAll: string;
begin
  Pump;
  Result     := FStdoutBuf;
  FStdoutBuf := '';
end;

function TGdbSession.TakeStderrAll: string;
begin
  Pump;
  Result     := FStderrBuf;
  FStderrBuf := '';
end;

function TGdbSession.HasStderr: Boolean;
begin
  Pump;
  Result := FStderrBuf <> '';
end;

function TGdbSession.StderrLineCount: Integer;
var I: Integer;
begin
  Pump;
  if FStderrBuf = '' then Exit(0);
  Result := 1;
  for I := 1 to Length(FStderrBuf) do
    if FStderrBuf[I] = #10 then Inc(Result);
  { trailing newline doesn't add a line }
  if (Length(FStderrBuf) > 0) and (FStderrBuf[Length(FStderrBuf)] = #10) then
    Dec(Result);
end;

function TGdbSession.IsRunning: Boolean;
begin
  Result := (FProc <> nil) and FProc.Running;
end;

function TGdbSession.Pid: Integer;
begin
  if FProc = nil then Result := 0 else Result := FProc.ProcessID;
end;

procedure TGdbSession.SendSignal(ASignNum: Integer);
begin
  if (FProc = nil) or (FProc.ProcessID <= 0) then Exit;
  FpKill(FProc.ProcessID, ASignNum);
end;

{ --- inferior status accessors --- }

procedure TGdbSession.NotifyRun;
begin
  FInfStatus    := isInfRunning;
  FInfStartTick := GetTickCount64;
  FInfEndTick   := 0;
  FInfDetail    := '';
  FBreakAtTick  := 0;   { cancel any stale timer from a previous run }
end;

function TGdbSession.InferiorStatus: TInferiorStatus;
begin
  Result := FInfStatus;
end;

function TGdbSession.InferiorStatusText: string;
begin
  case FInfStatus of
    isNotStarted: Result := 'not started';
    isInfRunning: Result := 'running';
    isStopped:    Result := 'stopped';
    isExitedOk:   Result := 'exited normally';
    isExitedErr:  Result := 'exited with error';
    isCrashed:    Result := 'crashed';
    isTerminated: Result := 'terminated';
  end;
end;

function TGdbSession.InferiorElapsedMs: Int64;
var EndTick: QWord;
begin
  if FInfStartTick = 0 then Exit(0);
  if FInfStatus = isInfRunning then
    EndTick := GetTickCount64
  else
    EndTick := FInfEndTick;   { frozen for isStopped and all terminal states }
  Result := Int64(EndTick - FInfStartTick);
end;

function TGdbSession.InferiorDetail: string;
begin
  Result := FInfDetail;
end;

{ --- break-at timer --- }

procedure TGdbSession.SetBreakAt(ADelayMs: Int64; ASignal: Integer = 2);
begin
  if ADelayMs <= 0 then
  begin
    FBreakAtTick := 0;
    Exit;
  end;
  FBreakAtSignal := ASignal;
  FBreakAtTick   := GetTickCount64 + QWord(ADelayMs);
end;

function TGdbSession.SetBreakAtFromStart(AOffsetMs: Int64; ASignal: Integer = 2): Boolean;
begin
  Result := False;
  if FInfStartTick = 0 then Exit;   { run/r/start not yet sent }
  Result         := True;
  FBreakAtSignal := ASignal;
  FBreakAtTick   := FInfStartTick + QWord(AOffsetMs);
  { CheckBreakAt in Pump will fire immediately on next tick if already past. }
end;

function TGdbSession.BreakAtRemainingMs: Int64;
var Now_: QWord;
begin
  if FBreakAtTick = 0 then Exit(-1);
  Now_ := GetTickCount64;
  if Now_ >= FBreakAtTick then Exit(0);
  Result := Int64(FBreakAtTick - Now_);
end;

function TGdbSession.BreakAtSignal: Integer;
begin
  Result := FBreakAtSignal;
end;

procedure TGdbSession.Stop;
begin
  if FProc = nil then Exit;
  try
    if FProc.Running then
    begin
      try FProc.Terminate(0); except end;
      try FProc.WaitOnExit; except end;
    end;
  finally
    FreeAndNil(FProc);
  end;
end;

end.
