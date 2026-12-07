%% gun_bench — gun under the client benchmark's contract:
%%
%%   erl -noshell -pa <ebins> -s gun_bench main -extra <scenario> <url> <h1|h2|h3> <ca.pem|-> <n> <c>
%%
%% The arguments come after `-extra`, where erl leaves them alone: as `-run` arguments, the contract's
%% `-` (no CA) would be read as one of erl's own flags.
%% one JSON line out. gun has no pool: HTTP/2 workers share one connection's streams, HTTP/1.1
%% workers get a connection each. No HTTP/3 (halt 3, N/A). CPU is the VM's runtime counter, which
%% includes its schedulers' busy-waiting: that is what the BEAM costs by default.
-module(gun_bench).
-export([main/0]).

main() ->
    case init:get_plain_arguments() of
        [Scenario, Url, Proto, Ca, NText, CText] -> main(Scenario, Url, Proto, Ca, NText, CText);
        _ -> io:format(standard_error, "usage: <scenario> <url> <proto> <ca.pem> <n> <c>~n", []), halt(2)
    end.

main(Scenario, Url, Proto, Ca, NText, CText) ->
    Proto =:= "h3" andalso halt(3),
    {ok, _} = application:ensure_all_started(gun),
    #{scheme := Scheme, host := Host, port := Port, path := Path} = uri_string:parse(Url),
    N = list_to_integer(NText),
    C = list_to_integer(CText),
    Opts = options(Scheme, Host, Proto, Ca),
    Result = run(Scenario, {Host, Port, Path, Opts}, N, C),
    io:format("~s~n", [encode(Result#{requests => N})]),
    halt(0).

options("http", _, _, _) ->
    #{protocols => [http], retry => 0};
options("https", Host, Proto, Ca) ->
    Trust = case Ca of
        "-" -> [{cacerts, public_key:cacerts_get()}];
        _ -> [{cacertfile, Ca}]
    end,
    Tls = [{verify, verify_peer}, {server_name_indication, Host},
           {customize_hostname_check, [{match_fun, public_key:pkix_verify_hostname_match_fun(https)}]}
           | Trust],
    #{transport => tls, tls_opts => Tls, protocols => [protocol(Proto)], retry => 0}.

protocol("h1") -> http;
protocol("h2") -> http2.

connect({Host, Port, _, Opts}) ->
    {ok, Conn} = gun:open(Host, Port, Opts),
    {ok, _} = gun:await_up(Conn, 10000),
    Conn.

%% Bytes of the body, or error for a failure or a non-2xx status.
fetch(Conn, Path) ->
    Ref = gun:get(Conn, Path),
    case gun:await(Conn, Ref, 60000) of
        {response, fin, Status, _} when Status div 100 =:= 2 -> {ok, 0};
        {response, nofin, Status, _} when Status div 100 =:= 2 -> body(Conn, Ref, 0);
        _ -> error
    end.

body(Conn, Ref, Count) ->
    case gun:await(Conn, Ref, 60000) of
        {data, nofin, Data} -> body(Conn, Ref, Count + byte_size(Data));
        {data, fin, Data} -> {ok, Count + byte_size(Data)};
        _ -> error
    end.

cpu_us() ->
    {Total, _} = statistics(runtime),
    Total * 1000.

now_us() -> erlang:monotonic_time(microsecond).

%% Runs `Count` timed fetches on `Conn`, returning {Samples, Bytes, Errors}.
timed(Conn, Path, Count) ->
    lists:foldl(fun(_, {Samples, Bytes, Errors}) ->
        Began = now_us(),
        Outcome = fetch(Conn, Path),
        Sample = now_us() - Began,
        case Outcome of
            {ok, Got} -> {[Sample | Samples], Bytes + Got, Errors};
            error -> {[Sample | Samples], Bytes, Errors + 1}
        end
    end, {[], 0, 0}, lists:seq(1, Count)).

run(Scenario, Target = {_, _, Path, _}, N, _C) when Scenario =:= "warm"; Scenario =:= "download" ->
    Conn = connect(Target),
    Warmups = case Scenario of "download" -> 1; _ -> 100 end,
    [fetch(Conn, Path) || _ <- lists:seq(1, Warmups)],
    {Cpu, Start} = {cpu_us(), now_us()},
    {Samples, Bytes, Errors} = timed(Conn, Path, N),
    Result = #{samples_us => lists:reverse(Samples), elapsed_us => now_us() - Start,
               cpu_us => cpu_us() - Cpu, bytes => Bytes, errors => Errors},
    gun:close(Conn),
    Result;
run("concurrent", Target = {_, _, Path, Opts}, N, C) ->
    Shared = maps:get(protocols, Opts) =:= [http2],
    Conns = case Shared of
        true -> lists:duplicate(C, connect(Target));
        false -> [connect(Target) || _ <- lists:seq(1, C)]
    end,
    Next = atomics:new(1, []),
    Parent = self(),
    Work = fun(Conn, Limit) ->
        Loop = fun Loop(Bytes, Errors) ->
            case atomics:add_get(Next, 1, 1) =< Limit of
                true ->
                    case fetch(Conn, Path) of
                        {ok, Got} -> Loop(Bytes + Got, Errors);
                        error -> Loop(Bytes, Errors + 1)
                    end;
                false -> Parent ! {done, Bytes, Errors}
            end
        end,
        Loop(0, 0)
    end,
    Gather = fun(Limit) ->
        atomics:put(Next, 1, 0),
        [spawn_link(fun() -> Work(Conn, Limit) end) || Conn <- Conns],
        lists:foldl(fun(_, {B, E}) -> receive {done, Bytes, Errors} -> {B + Bytes, E + Errors} end end,
                    {0, 0}, Conns)
    end,
    Gather(C * 4),
    {Cpu, Start} = {cpu_us(), now_us()},
    {Bytes, Errors} = Gather(N),
    Result = #{samples_us => [], elapsed_us => now_us() - Start, cpu_us => cpu_us() - Cpu,
               bytes => Bytes, errors => Errors},
    [gun:close(Conn) || Conn <- lists:usort(Conns)],
    Result;
run("cold", Target = {_, _, Path, _}, N, _C) ->
    Once = fun() ->
        Began = now_us(),
        Conn = connect(Target),
        Outcome = fetch(Conn, Path),
        gun:close(Conn),
        {now_us() - Began, Outcome}
    end,
    [Once() || _ <- lists:seq(1, 3)],
    {Cpu, Start} = {cpu_us(), now_us()},
    Runs = [Once() || _ <- lists:seq(1, N)],
    #{samples_us => [Sample || {Sample, _} <- Runs], elapsed_us => now_us() - Start,
      cpu_us => cpu_us() - Cpu,
      bytes => lists:sum([Got || {_, {ok, Got}} <- Runs]),
      errors => length([x || {_, error} <- Runs])};
run(_, _, _, _) ->
    halt(2).

encode(#{samples_us := Samples} = Result) ->
    Fields = [io_lib:format("\"~s\":~b", [Key, maps:get(Key, Result)])
              || Key <- [elapsed_us, cpu_us, requests, bytes, errors]],
    ["{\"samples_us\":[", lists:join(",", [integer_to_list(S) || S <- Samples]), "],",
     lists:join(",", Fields), "}"].
