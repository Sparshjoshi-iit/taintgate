"""OpenTelemetry integration: export gateway decisions to Jaeger (C-12).

A tiny wrapper around the OTel SDK's HTTP OTLP exporter. ``init_tracer`` points at a
Jaeger collector (default http://localhost:4318/v1/traces); ``record_decision`` turns
a gateway decision into a span. The gateway's ``observer`` hook feeds it live.
"""

from __future__ import annotations

from taintgate.enforcement import DecisionRecord

__all__ = ["init_tracer", "record_decision"]


def init_tracer(service_name: str = "taintgate", endpoint: str = "http://localhost:4318/v1/traces"):
    from opentelemetry import trace
    from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
    from opentelemetry.sdk.resources import Resource
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import SimpleSpanProcessor

    provider = TracerProvider(resource=Resource({"service.name": service_name}))
    provider.add_span_processor(SimpleSpanProcessor(OTLPSpanExporter(endpoint=endpoint)))
    trace.set_tracer_provider(provider)
    return trace.get_tracer(service_name)


def record_decision(tracer, record: DecisionRecord) -> None:
    if not isinstance(record, DecisionRecord):
        raise TypeError("record must be a DecisionRecord")
    span = tracer.start_span("authorize_and_execute")
    span.set_attribute("tool", record.tool)
    span.set_attribute("decision", record.decision)
    span.set_attribute("request_hash", record.request_hash)
    span.set_attribute("provenance_hash", record.provenance_hash)
    span.end()
