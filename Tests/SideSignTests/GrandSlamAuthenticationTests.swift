import Testing
@testable import SideSign

@Suite("GrandSlam Authentication Classification")
struct GrandSlamAuthenticationTests {

    @Test
    func anisetteIdentityMismatchHasDedicatedErrorType() {
        let error = GrandSlamResponseClassifier.authenticationError(
            for: GrandSlamAuthErrorCodes.anisetteIdentityMismatch,
            message: "Possible environment mismatch"
        )

        #expect(error is AnisetteIdentityMismatchError)
    }

    @Test
    func incorrectPasswordKeepsExistingErrorMapping() {
        let error = GrandSlamResponseClassifier.authenticationError(
            for: GrandSlamAuthErrorCodes.incorrectCredentials,
            message: "Incorrect password"
        )

        guard let developerPortalError = error as? DeveloperPortalError,
              case .incorrectCredentials(let cause) = developerPortalError else {
            Issue.record("Incorrect credentials must retain the existing DeveloperPortalError mapping.")
            return
        }
        #expect(cause == "Incorrect password")
    }

    @Test
    func twoFactorAuthenticationResponseRemainsRecognized() {
        let trustedDeviceResponse: [String: any Sendable] = [
            "Status": ["au": "trustedDeviceSecondaryAuth"]
        ]
        let pushedCodeResponse: [String: any Sendable] = [
            "Status": ["hsc": 409]
        ]

        #expect(GrandSlamResponseClassifier.authenticationType(from: trustedDeviceResponse) == "trustedDeviceSecondaryAuth")
        #expect(GrandSlamResponseClassifier.authenticationType(from: pushedCodeResponse) == "pushedCode")
    }

    @Test
    func otherServerErrorsRemainGeneric() {
        let error = GrandSlamResponseClassifier.authenticationError(for: -12345, message: "Service error")

        guard let serverError = error as? ServerError,
              case .underlyingError(let code, let message) = serverError else {
            Issue.record("Unrecognized GrandSlam errors must retain the generic ServerError mapping.")
            return
        }
        #expect(code == -12345)
        #expect(message == "Service error")
        #expect(!(error is AnisetteIdentityMismatchError))
    }

    @Test
    func serialNumberIsIncludedInAllGrandSlamRequestStages() {
        let anisetteData = AnisetteData(
            machineID: "machine-id",
            oneTimePassword: "otp",
            localUserID: "local-user",
            routingInfo: "routing",
            deviceID: "device-id",
            serialNumber: "C02000000000",
            clientInfo: "client-info",
            userAgent: "user-agent",
            clientTime: "2026-12-30T00:00:00Z",
            locale: "en_US",
            timeZone: "UTC"
        )

        let clientDictionary = GrandSlamResponseClassifier.clientDictionary(
            from: anisetteData,
            service: Constants.GrandSlam.service
        )

        let requests: [[String: any Sendable]] = [
            GrandSlamResponseClassifier.addingClientDictionary(clientDictionary, to: ["o": "init"]),
            GrandSlamResponseClassifier.addingClientDictionary(clientDictionary, to: ["o": "complete"]),
            GrandSlamResponseClassifier.addingClientDictionary(clientDictionary, to: ["o": "apptokens"])
        ]

        for request in requests {
            let payload = request["cpd"] as? [String: any Sendable]
            #expect(payload?["X-Apple-I-SRL-NO"] as? String == anisetteData.serialNumber)
        }
    }
}
