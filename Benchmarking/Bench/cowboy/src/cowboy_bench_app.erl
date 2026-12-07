%% cowboy_bench_app — Cowboy baseline for the consolidated battletest.
%%
%% The shared parity route set (/, /json, /payload, /hello/<name>, POST /echo, /health) on Cowboy's
%% router, its acceptors and connection processes spread over every BEAM scheduler (one per core),
%% so every server runs an identical workload under the same load generator. The port comes from the
%% BENCH_PORT environment variable (default 8092).
-module(cowboy_bench_app).
-behaviour(application).
-export([start/2, stop/1]).

start(_Type, _Args) ->
    Port = list_to_integer(os:getenv("BENCH_PORT", "8092")),
    Dispatch = cowboy_router:compile([{'_', [
        {"/", cowboy_bench_handler, root},
        {"/health", cowboy_bench_handler, health},
        {"/plaintext", cowboy_bench_handler, plaintext},
        {"/json", cowboy_bench_handler, json},
        {"/payload", cowboy_bench_handler, payload},
        {"/hello/:name", cowboy_bench_handler, hello},
        {"/echo", cowboy_bench_handler, echo}
    ]}]),
    {ok, _} = cowboy:start_clear(bench_http,
        [{ip, {127, 0, 0, 1}}, {port, Port}],
        #{env => #{dispatch => Dispatch}}),
    {ok, self()}.

stop(_State) ->
    ok = cowboy:stop_listener(bench_http).
