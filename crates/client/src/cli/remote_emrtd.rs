// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Standalone travel check through a paired phone (RAPP §9.4).

use std::process::ExitCode;

use refineid_rapp::TravelRequest;
use refineid_rapp_core::operations::{CardOperation, CardOperationResult};
use refineid_rapp_core::remote::{RemoteError, RemoteReader};

use super::card_pair::DISCOVERY_TIMEOUT;
use crate::exit_status::ExitStatus;

/// A passport needs no login identity. Request only its DG1 format.
fn request() -> Result<TravelRequest, refineid_rapp::CardOperationError> {
    TravelRequest::reconstruct(TravelRequest::DOCUMENT_TYPE, None)
}

pub(super) fn run() -> ExitCode {
    let Ok(scan) = request() else {
        eprintln!("card emrtd: invalid travel selection");
        return ExitStatus::RuntimeFailure.into();
    };
    // Core requires the live standalone scanner offer even when the phone
    // also reports an identity that can serve a card-bound read.
    let result = RemoteReader::open_local().and_then(|mut reader| {
        reader.execute(
            None,
            &CardOperation::ReadTravelDocument(scan),
            DISCOVERY_TIMEOUT,
        )
    });
    match result {
        Ok(CardOperationResult::TravelDocument(document)) => {
            if let Some(format) = &document.fields().document_type {
                println!("{format} (phone reports a DG1 hash match)");
                return ExitStatus::Ok.into();
            }
            eprintln!("card emrtd: missing document format");
        }
        Ok(_) => eprintln!("card emrtd: unexpected phone response"),
        Err(RemoteError::NotPaired) => {
            eprintln!("no phone paired. Run `refineid phone pair` first.");
        }
        Err(error) => eprintln!("card emrtd: {error}"),
    }
    ExitStatus::RuntimeFailure.into()
}

#[cfg(test)]
mod tests {
    #[test]
    fn standalone_check_requests_only_the_format() -> Result<(), refineid_rapp::CardOperationError>
    {
        let scan = super::request()?;
        assert_eq!(scan.fingerprint(), None);
        assert_eq!(scan.fields(), super::TravelRequest::DOCUMENT_TYPE);
        assert!(!scan.available(None));
        Ok(())
    }

    #[test]
    fn a_travel_card_alone_is_insufficient() -> Result<(), refineid_rapp::CardOperationError> {
        use refineid_rapp::{
            CardPresence, CardReader, CardStatusMessage, CertificateFingerprint, RappCardTravel,
            RappSigningAvailability,
        };

        let scan = super::request()?;
        let mut status = CardStatusMessage {
            travel: false,
            card: CardPresence::Present(
                CertificateFingerprint::of_certificate(b"synthetic authentication certificate"),
                RappSigningAvailability::Available,
                RappCardTravel::Available,
            ),
            reader: CardReader::Attached,
        };
        assert!(!scan.available(Some(status)));
        status.travel = true;
        assert!(scan.available(Some(status)));
        Ok(())
    }
}
