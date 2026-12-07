%% cowboy_bench_handler — one plain Cowboy handler per parity route.
-module(cowboy_bench_handler).
-export([init/2]).

-define(TEXT, #{<<"content-type">> => <<"text/plain; charset=utf-8">>}).
-define(JSON, #{<<"content-type">> => <<"application/json">>}).

init(Req, root) -> reply(?TEXT, <<"Hello from the Cowboy baseline.\n">>, Req, root);
init(Req, health) -> reply(?TEXT, <<"OK\n">>, Req, health);
%% The framework-floor parity route: byte-identical on every server in the field.
init(Req, plaintext) -> reply(?TEXT, <<"Hello, World!">>, Req, plaintext);
init(Req, json) -> reply(?JSON, <<"{\"message\":\"Hello, World!\"}">>, Req, json);
init(Req, payload) ->
    %% 32 x 32 B = 1024 B of compressible text.
    reply(?TEXT, binary:copy(<<"from-scratch swift http server. ">>, 32), Req, payload);
init(Req0, hello) ->
    Name = cowboy_req:binding(name, Req0),
    #{greeting := Greeting} = cowboy_req:match_qs([{greeting, [], <<"Hello">>}], Req0),
    reply(?TEXT, <<Greeting/binary, ", ", Name/binary, "!\n">>, Req0, hello);
init(Req0, echo) ->
    {ok, Body, Req1} = read_body(Req0, <<>>),
    reply(?JSON, Body, Req1, echo).

reply(Headers, Body, Req0, State) ->
    {ok, cowboy_req:reply(200, Headers, Body, Req0), State}.

read_body(Req0, Acc) ->
    case cowboy_req:read_body(Req0) of
        {ok, Data, Req} -> {ok, <<Acc/binary, Data/binary>>, Req};
        {more, Data, Req} -> read_body(Req, <<Acc/binary, Data/binary>>)
    end.
