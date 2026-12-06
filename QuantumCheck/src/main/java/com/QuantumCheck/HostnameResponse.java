package com.QuantumCheck;

import com.fasterxml.jackson.annotation.JsonInclude;

@JsonInclude(JsonInclude.Include.NON_NULL)
public record HostnameResponse(String hostname, Integer distinctAddressesObserved) {
}
