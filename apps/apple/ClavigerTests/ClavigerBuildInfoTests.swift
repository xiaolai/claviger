import ClavigerCore
import Testing

struct ClavigerBuildInfoTests {
    @Test func formatsDisplayStringWithAndWithoutCommitSHA() {
        #expect(
            ClavigerBuildInfo.formatDisplayString(version: "0.4.0", buildNumber: "298")
                == "Version 0.4.0 (Build 298)"
        )
        #expect(
            ClavigerBuildInfo.formatDisplayString(version: "0.4.0", buildNumber: "298", gitSHA: "07e1f94")
                == "Version 0.4.0 (Build 298 · 07e1f94)"
        )
    }

    @Test func trimsWhitespaceAndAppliesFallbacks() {
        #expect(
            ClavigerBuildInfo.formatDisplayString(version: "  ", buildNumber: "\n", gitSHA: "   ")
                == "Version 1.0.10 (Build 1)"
        )
        #expect(
            ClavigerBuildInfo.formatCompactString(version: " 1.0.10 ", buildNumber: " 301 ")
                == "Version 1.0.10 (301)"
        )
    }

    @Test func formatsCopyableSummary() {
        #expect(
            ClavigerBuildInfo.formatCopyableSummary(version: "0.4.0", buildNumber: "298", gitSHA: "abc1234")
                == "Claviger Version 0.4.0 (Build 298 · abc1234)"
        )
        #expect(
            ClavigerBuildInfo.formatCopyableSummary(version: "0.4.0", buildNumber: "298")
                == "Claviger Version 0.4.0 (Build 298)"
        )
    }

    @Test func exposesCanonicalAuthorAndRepositoryMetadata() {
        #expect(ClavigerBuildInfo.authorHandle == "@xiaolai")
        #expect(ClavigerBuildInfo.authorURLString == "https://lixiaolai.com")
        #expect(ClavigerBuildInfo.authorURL.absoluteString == "https://lixiaolai.com")
        #expect(ClavigerBuildInfo.repositoryURLString == "https://github.com/xiaolai/claviger")
        #expect(ClavigerBuildInfo.repositoryDisplayName == "github.com/xiaolai/claviger")
        #expect(ClavigerBuildInfo.repositoryURL.absoluteString == "https://github.com/xiaolai/claviger")
    }
}
