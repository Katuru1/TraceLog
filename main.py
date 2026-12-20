import streamlit as st

import csv
import io
import os

from src.event_log_parser import extract_events
from src.timeline_builder import build_timeline
from src.ai_interpreter import interpret_timeline
from src.evidence_validator import (
    extract_cited_references,
    validate_event_references
)
from src.styles import load_styles


# Configure the application
st.set_page_config(
    page_title="TraceLog - Digital Forensics",
    page_icon="🔍",
    layout="wide"
)
load_styles()
# Shared investigation data
if "events" not in st.session_state:
    st.session_state.events = []

if "timeline" not in st.session_state:
    st.session_state.timeline = []

if "interpretation" not in st.session_state:
    st.session_state.interpretation = ""

if "uploaded_filename" not in st.session_state:
    st.session_state.uploaded_filename = ""

# Sidebar navigation
with st.sidebar:
    st.title("🔰 TraceLog")
    st.caption("Digital Forensics")
    st.divider()

    selected_page = st.radio(
        "NAVIGATION",
        [
            "Dashboard",
            "Event Timeline",
            "Evidence Explorer",
            "AI Interpretation",
            "Reports",
            "Settings"
        ]
    )

    st.divider()
    st.caption("TraceLog v1.0")
    st.caption("AI-Assisted Windows Event Log Analysis")

# Dashboard heading
if selected_page == "Dashboard":
    st.title("Investigation Dashboard")
    st.subheader("AI-Assisted Windows Event Log Timeline Analysis")

    st.caption(
        "Upload and examine Windows Event Logs, "
        "reconstruct forensic timelines and review AI-assisted findings."
    )

    st.divider()

    # Dashboard summary cards
    st.subheader("Investigation Summary")

    col1, col2, col3, col4 = st.columns(4)

    with col1:
        events_metric = st.empty()
        events_metric.metric("Events Extracted", 0)

    with col2:
        timeline_metric = st.empty()
        timeline_metric.metric("Timeline Records", 0)

    with col3:
        ids_metric = st.empty()
        ids_metric.metric("Unique Event IDs", 0)

    with col4:
        computers_metric = st.empty()
        computers_metric.metric("Source Computers", 0)

    st.divider()


    # File upload section
    st.header("Upload Windows Event Log")

    uploaded_file = st.file_uploader(
        "Select a Windows Event Log file (.evtx)",
        type=["evtx"]
    )


    if uploaded_file is not None:

        st.success(f"File selected: {uploaded_file.name}")

        # Save the uploaded file
        temp_path = f"data/raw/{uploaded_file.name}"

        with open(temp_path, "wb") as file:
            file.write(uploaded_file.getbuffer())

        # Extract Windows Event Log records
        try:

            events = extract_events(temp_path)
            st.session_state.events = events
            st.session_state.uploaded_filename = uploaded_file.name

            st.success("Event extraction completed successfully!")

            st.write(f"Total event records extracted: {len(events)}")

            # Display extracted records
            st.subheader("Extracted Event Records")

            display_events = [
                {
                    "Event ID": event.get("event_id"),
                    "Date and Time": event.get("timestamp"),
                    "Record ID": event.get("record_id"),
                    "Provider": event.get("provider"),
                    "Computer": event.get("computer"),
                    "Channel": event.get("channel")
                }
                for event in events
            ]

            st.dataframe(
                display_events,
                width="stretch"
            )

            # Reconstruct chronological timeline
            timeline = build_timeline(events)
            st.session_state.timeline = timeline
            
            # Update dashboard statistics
            events_metric.metric("Events Extracted", len(events))

            timeline_metric.metric("Timeline Records", len(timeline))

            unique_event_ids = {
                event.get("event_id")
                for event in events
                if event.get("event_id") is not None
            }

            ids_metric.metric("Unique Event IDs", len(unique_event_ids))

            source_computers = {
                event.get("computer")
                for event in events
                if event.get("computer")
            }

            computers_metric.metric("Source Computers", len(source_computers))
            st.divider()

            st.subheader("Current Investigation")

            with st.container(border=True):
                col1, col2, col3, col4 = st.columns(4)

                with col1:
                    st.write("**Uploaded File**")
                    st.write(uploaded_file.name)

                with col2:
                    st.write("**Extraction Status**")
                    st.success("Succcessful")

                with col3:
                    st.write("**Total Records**")
                    st.metric(u"Records", len(events))

                with col4:
                    st.write("**Source Computer**")
                    st.write(", ".join(sorted(source_computers)) if source_computers else "Not identified")


            st.subheader("Event Timeline")

            display_timeline = [
                {
                    "Event ID": event.get("event_id"),
                    "Date and Time": event.get("timestamp"),
                    "Record ID": event.get("record_id"),
                    "Provider": event.get("provider"),
                    "Computer": event.get("computer"),
                    "Channel": event.get("channel"),
                    "Event Details": "; ".join(
                        f"{item.get('name')}: {item.get('value')}"
                        for item in (event.get("event_data") or [])
                    )
                }
                for event in timeline
            ]

            selected_event_table = st.dataframe(
                display_timeline,
                width="stretch",
                on_select="rerun",
                selection_mode="single-row"
            )

            # Display selected evidence details
            if selected_event_table.selection.rows:

                selected_row = selected_event_table.selection.rows[0]
                selected_event = timeline[selected_row]

                st.subheader("Evidence Details")

                st.write("Event ID:", selected_event.get("event_id"))
                st.write("Record ID:", selected_event.get("record_id"))
                st.write("Timestamp:", selected_event.get("timestamp"))
                st.write("Provider:", selected_event.get("provider"))
                st.write("Computer:", selected_event.get("computer"))
                st.write("Channel:", selected_event.get("channel"))

                event_details = {
                    item.get("name"): item.get("value")
                    for item in (selected_event.get("event_data") or [])
                }

                st.write("Original Event Data")
                st.json(event_details)

            # Generate AI interpretation
            if st.button("Generate AI Interpretation"):

                try:

                    with st.spinner(
                        "AI is analyzing the event timeline..."
                    ):
                        interpretation = interpret_timeline(timeline)

                    st.session_state.interpretation = interpretation

                    st.subheader("AI Interpretation")
                    st.markdown(interpretation)

                    # Extract AI-cited evidence references
                    st.subheader("Evidence Reference Validation")

                    try:

                        references = extract_cited_references(
                            interpretation
                        )

                        validation_results = validate_event_references(
                            events,
                            references
                        )

                        if validation_results:

                            valid_count = sum(
                                result["valid"]
                                for result in validation_results
                            )

                            invalid_count = (
                                len(validation_results) - valid_count
                            )

                            st.write(
                                f"Total references checked: "
                                f"{len(validation_results)}"
                            )

                            col1, col2 = st.columns(2)

                            col1.metric(
                                "Valid References",
                                valid_count
                            )

                            col2.metric(
                                "Invalid References",
                                invalid_count
                            )

                            st.dataframe(
                                validation_results,
                                width="stretch"
                            )

                            if invalid_count == 0:
                                st.success(
                                    "All cited evidence references "
                                    "were found in the extracted records."
                                )
                            else:
                                st.warning(
                                    "Some cited evidence references "
                                    "could not be found. Review them "
                                    "before relying on the interpretation."
                                )

                        else:
                            st.warning(
                                "The AI report did not contain "
                                "any evidence references to validate."
                            )

                    except ValueError as error:

                        st.warning(
                            f"Evidence references could not be extracted: {error}"
                        )

                except Exception as error:

                    st.error(
                        f"AI interpretation failed: {error}"
                    )

        except Exception as error:

            st.error(
                f"Event extraction failed: {error}"
            )

elif selected_page == "Event Timeline":
    st.title("Event Timeline")
    st.subheader("Chronological Windows Event Records")

    if st.session_state.timeline:
        timeline_display = [
            {
                "Event ID": event.get("event_id"),
                "Date and Time": event.get("timestamp"),
                "Record ID": event.get("record_id"),
                "Provider": event.get("provider"),
                "Computer": event.get("computer"),
                "Channel": event.get("channel")
            }
            for event in st.session_state.timeline
        ]

        st.dataframe(timeline_display, width="stretch")
    else:
        st.info("Upload a Windows Event Log file from the Dashboard first.")

elif selected_page == "Evidence Explorer":
    st.title("Evidence Explorer")
    st.subheader("Inspect Extracted Windows Event Records")

    if st.session_state.events:
        st.write(
            f"Total evidence records: {len(st.session_state.events)}"
        )

        event_options = list(range(len(st.session_state.events)))

        selected_index = st.selectbox(
            "Select an event to inspect",
            event_options,
            format_func=lambda i: (
                f"Record ID: {st.session_state.events[i].get('record_id')} "
                f"| Event ID: {st.session_state.events[i].get('event_id')}"
            )
        )

        selected_event = st.session_state.events[selected_index]

        st.subheader("Complete Event Details")
        st.json(selected_event)

    else:
        st.info("Upload a Windows Event Log file from the Dashboard first.")


elif selected_page == "AI Interpretation":
    st.title("AI Interpretation")
    st.subheader("AI-Assisted Forensic Findings")

    if not st.session_state.events:
        st.info("Upload a Windows Event Log file from the Dashboard first.")

    elif not st.session_state.interpretation:
        st.info(
            "No AI interpretation is available yet. "
            "Go to the Dashboard and select Generate AI Interpretation."
        )

    else:
        st.markdown(st.session_state.interpretation)

        st.divider()
        st.subheader("Evidence Reference Validation")

        try:
            references = extract_cited_references(
                st.session_state.interpretation
            )

            validation_results = validate_event_references(
                st.session_state.events,
                references
            )

            if validation_results:
                valid_count = sum(
                    result["valid"]
                    for result in validation_results
                )

                invalid_count = (
                    len(validation_results) - valid_count
                )

                col1, col2 = st.columns(2)

                col1.metric("Valid References", valid_count)
                col2.metric("Invalid References", invalid_count)

                st.dataframe(
                    validation_results,
                    width="stretch"
                )

            else:
                st.warning(
                    "The AI interpretation contains no evidence "
                    "references to validate."
                )

        except ValueError as error:
            st.warning(f"Evidence validation issue: {error}")

        except Exception as error:
            st.error(f"Validation failed: {error}")


elif selected_page == "Reports":
    st.title("Investigation Reports")
    st.subheader("Review and Export Investigation Results")

    if not st.session_state.events:
        st.info(
            "Upload a Windows Event Log file from the Dashboard first."
        )

    else:
        events = st.session_state.events
        timeline = st.session_state.timeline
        interpretation = st.session_state.interpretation

        st.subheader("Investigation Summary")

        col1, col2, col3 = st.columns(3)

        col1.metric("Events Extracted", len(events))
        col2.metric("Timeline Records", len(timeline))
        col3.metric(
            "Unique Event IDs",
            len({
                event.get("event_id")
                for event in events
                if event.get("event_id") is not None
            })
        )

        st.write(
            "**Uploaded File:**",
            st.session_state.uploaded_filename or "Not recorded"
        )

        st.divider()

        st.subheader("Timeline Export")

        if timeline:
            csv_buffer = io.StringIO()

            fieldnames = [
                "event_id",
                "timestamp",
                "record_id",
                "provider",
                "computer",
                "channel",
                "event_data"
            ]

            writer = csv.DictWriter(
                csv_buffer,
                fieldnames=fieldnames
            )

            writer.writeheader()

            for event in timeline:
                row = {
                    key: event.get(key)
                    for key in fieldnames
                }
                writer.writerow(row)

            st.download_button(
                label="Download Timeline CSV",
                data=csv_buffer.getvalue(),
                file_name="tracelog_timeline.csv",
                mime="text/csv"
            )

        else:
            st.warning("No timeline records are available.")

        st.divider()

        st.subheader("AI Investigation Report")

        if interpretation:
            report_text = f"""
TRACELOG - DIGITAL FORENSICS
INVESTIGATION REPORT

Uploaded File:
{st.session_state.uploaded_filename}

Total Events Extracted:
{len(events)}

Timeline Records:
{len(timeline)}

AI INTERPRETATION
-----------------

{interpretation}

-----------------
END OF REPORT

Note: AI-generated findings require verification
by a human investigator against the original evidence.
"""

            st.download_button(
                label="Download AI Investigation Report",
                data=report_text,
                file_name="tracelog_investigation_report.txt",
                mime="text/plain"
            )

            st.success("AI interpretation is available for export.")

        else:
            st.info(
                "Generate an AI interpretation from the Dashboard "
                "before exporting the AI investigation report."
            )

 
elif selected_page == "Settings":
    st.title("Settings")
    st.subheader("TraceLog Application Configuration")

    st.caption(
        "Manage application information, AI configuration "
        "and data-handling information."
    )

    st.divider()

    # Application Information
    st.subheader("1. Application Information")

    col1, col2 = st.columns(2)

    with col1:
        st.metric("Application", "TraceLog")

    with col2:
        st.metric("Version", "1.0")

    st.write(
        "**Purpose:** AI-assisted interpretation of "
        "Windows Event Log timelines for digital forensic investigations."
    )

    st.divider()

    # AI Configuration
    st.subheader("2. AI Configuration")

    if os.getenv("OPENAI_API_KEY"):
        st.success("OpenAI API credentials detected.")
    else:
        st.warning("OpenAI API credentials were not detected.")

    st.write("**AI Provider:** OpenAI API")
    st.write("**API Key:** Hidden for security.")
    st.caption(
        "The AI service is used to interpret selected Windows "
        "Event Log records and generate forensic findings."
    )

    st.divider()

    # Data Handling
    st.subheader("3. Data Handling")

    st.write(
        "- Uploaded Windows Event Log files are saved in the "
        "`data/raw` project folder."
    )
    st.write(
        "- Processed timeline data can be exported as CSV."
    )
    st.write(
        "- AI-generated investigation reports can be exported "
        "as text files."
    )
    st.write(
        "- Only synthetic or publicly available datasets should "
        "be submitted to the cloud AI service under the approved "
        "research scope."
    )

    st.divider()

    # Research and Ethics
    st.subheader("4. Research and Ethics")

    st.info(
        "TraceLog is a research prototype designed to assist "
        "digital forensic investigations. AI-generated findings "
        "must be independently reviewed and verified by a human "
        "investigator before any conclusions are drawn."
    )

    st.divider()

    # Current Session
    st.subheader("5. Current Investigation Session")

    uploaded_filename = st.session_state.get(
        "uploaded_filename", ""
    )

    total_events = len(
        st.session_state.get("events", [])
    )

    col1, col2 = st.columns(2)

    with col1:
        st.metric(
            "Current Event Records",
            total_events
        )

    with col2:
        st.write("**Uploaded File**")
        st.write(uploaded_filename or "No file uploaded")

    st.divider()

    st.caption(
        "TraceLog v1.0 | AI-Assisted Windows Event Log Analysis"
    )