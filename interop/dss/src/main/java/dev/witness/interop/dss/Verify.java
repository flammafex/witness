package dev.witness.interop.dss;

import com.fasterxml.jackson.databind.ObjectMapper;
import eu.europa.esig.dss.diagnostic.DiagnosticData;
import eu.europa.esig.dss.enumerations.Indication;
import eu.europa.esig.dss.enumerations.SubIndication;
import eu.europa.esig.dss.evidencerecord.common.validation.DefaultEvidenceRecordValidator;
import eu.europa.esig.dss.jaxb.object.Message;
import eu.europa.esig.dss.model.FileDocument;
import eu.europa.esig.dss.simplereport.SimpleReport;
import eu.europa.esig.dss.spi.DSSUtils;
import eu.europa.esig.dss.spi.validation.CommonCertificateVerifier;
import eu.europa.esig.dss.spi.x509.CommonTrustedCertificateSource;
import eu.europa.esig.dss.validation.reports.Reports;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.DateTimeException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;

public final class Verify {
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final String USAGE = "verify --ers FILE --file ORIGINAL --trust CERT"
            + " [--trust CERT ...] [--validation-time ISO8601] [--report-dir DIR]";

    private Verify() {}

    public static void main(String[] args) throws IOException {
        Options options;
        try {
            options = Options.parse(args);
        } catch (IllegalArgumentException e) {
            System.err.println(e.getMessage());
            System.err.println("Usage: " + USAGE);
            System.exit(2);
            return;
        }

        Result result = new Result(null, null, null, List.of(), List.of(), List.of(), null);
        int status = 1;
        try {
            Reports reports = validate(options);
            result = summarize(reports);
            if (options.reportDir() != null) {
                writeReports(options.reportDir(), reports);
            }
            if (result.indication() == Indication.PASSED
                    || result.indication() == Indication.TOTAL_PASSED) {
                status = 0;
            }
        } catch (IOException | RuntimeException e) {
            result = result.withError(e.getClass().getSimpleName() + ": " + e.getMessage());
        }
        System.out.println(JSON.writeValueAsString(result));
        System.exit(status);
    }

    private static Reports validate(Options options) {
        var trust = new CommonTrustedCertificateSource();
        for (Path cert : options.trust()) {
            var token = DSSUtils.loadCertificate(cert.toFile());
            if (token == null) {
                throw new IllegalArgumentException("Cannot load certificate: " + cert);
            }
            trust.addCertificate(token);
        }
        var verifier = new CommonCertificateVerifier(true);
        verifier.setTrustedCertSources(trust);
        verifier.setAIASource(null);
        verifier.setCrlSource(null);
        verifier.setOcspSource(null);

        var validator = DefaultEvidenceRecordValidator.fromDocument(
                new FileDocument(options.evidenceRecord().toFile()));
        validator.setCertificateVerifier(verifier);
        validator.setDetachedContents(List.of(new FileDocument(options.original().toFile())));
        if (options.validationTime() != null) {
            validator.setValidationTime(options.validationTime());
        }
        return validator.validateDocument();
    }

    private static Result summarize(Reports reports) {
        SimpleReport simple = reports.getSimpleReport();
        DiagnosticData diagnostic = reports.getDiagnosticData();
        List<String> ids = simple.getEvidenceRecordIdList();
        if (ids.size() != 1) {
            throw new IllegalStateException("Expected exactly one evidence record; got " + ids.size());
        }
        String id = ids.getFirst();
        List<Timestamp> timestamps = simple.getEvidenceRecordTimestamps(id).stream().map(timestamp -> {
            String timestampId = timestamp.getId();
            Date time = timestamp.getProductionTime();
            var diagnosticTimestamp = diagnostic.getTimestampById(timestampId);
            var signer = diagnosticTimestamp == null ? null : diagnosticTimestamp.getSigningCertificate();
            String subject = signer == null ? null : signer.getCertificateDN();
            return new Timestamp(timestampId, time == null ? null : time.toInstant().toString(),
                    timestamp.getIndication(), timestamp.getSubIndication(), subject,
                    messages(simple.getAdESValidationErrors(timestampId), simple.getQualificationErrors(timestampId)),
                    messages(simple.getAdESValidationWarnings(timestampId), simple.getQualificationWarnings(timestampId)));
        }).toList();
        return new Result(id, simple.getIndication(id), simple.getSubIndication(id), timestamps,
                messages(simple.getAdESValidationErrors(id), simple.getQualificationErrors(id)),
                messages(simple.getAdESValidationWarnings(id), simple.getQualificationWarnings(id)), null);
    }

    private static List<Finding> messages(List<Message> ades, List<Message> qualification) {
        List<Finding> findings = new ArrayList<>(ades.size() + qualification.size());
        ades.forEach(m -> findings.add(new Finding("AdES", m.getKey(), m.getValue())));
        qualification.forEach(m -> findings.add(new Finding("qualification", m.getKey(), m.getValue())));
        return findings;
    }

    private static void writeReports(Path directory, Reports reports) throws IOException {
        Files.createDirectories(directory);
        Files.writeString(directory.resolve("simple-report.xml"), reports.getXmlSimpleReport(),
                StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
        Files.writeString(directory.resolve("detailed-report.xml"), reports.getXmlDetailedReport(),
                StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
    }

    private record Finding(String category, String key, String value) {}

    private record Timestamp(String id, String productionTime, Indication indication,
                             SubIndication subIndication, String signingCertificateSubject,
                             List<Finding> errors, List<Finding> warnings) {}

    private record Result(String id, Indication indication, SubIndication subIndication,
                          List<Timestamp> timestamps, List<Finding> errors, List<Finding> warnings,
                          String error) {
        Result withError(String error) {
            return new Result(id, indication, subIndication, timestamps, errors, warnings, error);
        }
    }

    private record Options(Path evidenceRecord, Path original, List<Path> trust,
                           Date validationTime, Path reportDir) {
        static Options parse(String[] args) {
            if (args.length == 0 || !"verify".equals(args[0])) {
                throw new IllegalArgumentException("Expected the verify command.");
            }
            Path evidenceRecord = null;
            Path original = null;
            List<Path> trust = new ArrayList<>();
            Date validationTime = null;
            Path reportDir = null;
            for (int i = 1; i < args.length; i += 2) {
                String flag = args[i];
                if (i + 1 >= args.length || args[i + 1].isEmpty() || args[i + 1].startsWith("--")) {
                    throw new IllegalArgumentException("Missing value for " + flag);
                }
                String value = args[i + 1];
                switch (flag) {
                    case "--ers" -> {
                        noRepeat(evidenceRecord, flag);
                        evidenceRecord = readPath(value);
                    }
                    case "--file" -> {
                        noRepeat(original, flag);
                        original = readPath(value);
                    }
                    case "--trust" -> trust.add(readPath(value));
                    case "--validation-time" -> {
                        noRepeat(validationTime, flag);
                        try {
                            validationTime = Date.from(Instant.parse(value));
                        } catch (DateTimeException | ArithmeticException | IllegalArgumentException e) {
                            throw new IllegalArgumentException(
                                    "Expected an ISO 8601 instant for --validation-time: " + value);
                        }
                    }
                    case "--report-dir" -> {
                        noRepeat(reportDir, flag);
                        reportDir = Path.of(value);
                    }
                    default -> throw new IllegalArgumentException("Unknown option: " + flag);
                }
            }
            if (evidenceRecord == null || original == null || trust.isEmpty()) {
                throw new IllegalArgumentException("--ers, --file and at least one --trust are required.");
            }
            return new Options(evidenceRecord, original, trust, validationTime, reportDir);
        }

        private static void noRepeat(Object existing, String flag) {
            if (existing != null) {
                throw new IllegalArgumentException("Duplicate option: " + flag);
            }
        }

        private static Path readPath(String value) {
            Path path = Path.of(value);
            if (!Files.isRegularFile(path) || !Files.isReadable(path)) {
                throw new IllegalArgumentException("Not a readable file: " + path);
            }
            return path;
        }
    }
}
