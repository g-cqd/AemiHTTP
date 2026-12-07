%% inets_bench — OTP's built-in inets httpd baseline for the consolidated battletest.
%%
%% The shared parity route set (/, /json, /payload, /hello/<name>, POST /echo, /health) as an inets
%% httpd callback module, with nothing outside OTP itself: the "Erlang with no dependencies" floor,
%% beside Cowboy as the production one. Port from argv (default 8093).
-module(inets_bench).
-export([start/1, do/1]).

-include_lib("inets/include/httpd.hrl").

-define(TEXT, "text/plain; charset=utf-8").
-define(JSON, "application/json").

start([PortArg]) ->
    ok = inets:start(),
    {ok, _} = inets:start(httpd, [
        {port, list_to_integer(atom_to_list(PortArg))},
        {bind_address, {127, 0, 0, 1}},
        {server_name, "inets_bench"},
        {server_root, "."},
        {document_root, "."},
        {modules, [?MODULE]},
        {max_clients, 100000},
        {keep_alive, true},  % max_keep_alive_request unset: no request limit per connection
        {keep_alive_timeout, 60}
    ]),
    receive stop -> ok end.

%% httpd callback: answer every request here; nothing falls through to other modules.
do(#mod{method = Method, request_uri = Uri, entity_body = Body}) ->
    {Path, Query} = split_query(Uri),
    {Status, Type, Reply} = route(Method, Path, Query, Body),
    Payload = iolist_to_binary(Reply),
    Head = [{code, Status}, {content_type, Type}, {content_length, integer_to_list(byte_size(Payload))}],
    {break, [{response, {response, Head, [Payload]}}]}.

route("GET", "/", _, _) -> {200, ?TEXT, "Hello from the inets baseline.\n"};
route("GET", "/health", _, _) -> {200, ?TEXT, "OK\n"};
%% The framework-floor parity route: byte-identical on every server in the field.
route("GET", "/plaintext", _, _) -> {200, ?TEXT, "Hello, World!"};
route("GET", "/json", _, _) -> {200, ?JSON, "{\"message\":\"Hello, World!\"}"};
route("GET", "/payload", _, _) ->
    %% 32 x 32 B = 1024 B of compressible text.
    {200, ?TEXT, lists:duplicate(32, "from-scratch swift http server. ")};
route("GET", "/hello/" ++ Name, Query, _) ->
    Greeting = proplists:get_value("greeting", uri_string:dissect_query(Query), "Hello"),
    {200, ?TEXT, [Greeting, ", ", Name, "!\n"]};
route("POST", "/echo", _, Body) -> {200, ?JSON, Body};
route(_, _, _, _) -> {404, ?TEXT, "Not Found"}.

split_query(Uri) ->
    case string:split(Uri, "?") of
        [Path, Query] -> {Path, Query};
        [Path] -> {Path, ""}
    end.
