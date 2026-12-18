import test from "node:test";
import assert from "node:assert/strict";
import { assess, dimensions, dnsComparison } from "../src/privacyAssessment.ts";

const state = {
  snap: { routing_mode: "global", tun_proxy_ready:true, tun_dns_ready:true },
  ipv4:"tunnel", ipv6:"unavailable",
  exposure:{mixed:"loopback", controller:"loopback", auth_required:true, transport:["tls_configured"]}
};
const browser = {
  web:["1.1.1.1"], candidates:[["srflx","1.1.1.1"]], ice_complete:true, has_reference:true,
  resolvers:["8.8.8.8"], environment:{ platform:"MacIntel",renderer:"Apple M4",language:"en-US",chinese_font:true }
};
const native = {
  dns_observations:["proxy","direct"].map(path => ({path,resolver_ip:"8.8.8.8"})),
  proxy_exit_ip:"1.1.1.1",stun_observations:["direct_udp","proxy_socks5_udp"].map(path => ({path,ok:true,mapped_ip:"1.1.1.1"}))
};

test("confirmed leaks override other grades even with incomplete evidence", () => {
  assert.equal(assess(undefined,{exposed:true}),"danger");
  for (const signal of ["udp_verdict","dns_verdict"])
    assert.equal(assess(state,browser,{...native,[signal]:"error"}),"danger");
  assert.equal(assess(state,{...browser,differs:true},native),"warning");
  assert.equal(assess({...state,exposure:{auth_required:false}}),"warning");
  assert.equal(assess({...state,ipv6:"outside"}),"warning");
  assert.equal(assess({...state,exposure:{transport:["tls_configured","unverified_tls"]}}),"warning");
});
test("environment changes cannot affect grades, missing and failed DNS never pass", () => {
  assert.equal(assess(state,browser,native),"sample");
  assert.equal(assess(state,{...browser,environment:null},native),"sample");
  assert.equal(assess(state,{...browser,has_reference:false},native),"unknown");
  for (const [patch,expected] of [[{resolvers:[]},"empty"],[{dns_failed:true},"failed"],[{resolvers:["9.9.9.9"]},"different"]]) {
    assert.equal(dnsComparison({...browser,...patch},native),expected);
    assert.equal(assess(state,{...browser,...patch},native),"unknown");
  }
  assert.equal(dnsComparison(browser),"partial");
  assert.equal(assess({...state,ipv6:"tunnel"},browser,native),"unknown");
});
test("no apparent 100 for an unmeasured dimension", () => {
  const score={services:[],network_breakdown:{ip_purity_score:100,link_quality_score:100}};
  assert.deepEqual(dimensions(score),{quality:undefined,reputation:undefined});
  assert.deepEqual(dimensions({...score,avg_latency_ms:10}),{quality:100,reputation:undefined});
  assert.deepEqual(dimensions({...score,exit_geo:{is_hosting:false}}),{quality:undefined,reputation:100});
});
