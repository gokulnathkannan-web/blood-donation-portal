document.addEventListener("DOMContentLoaded", () => {
  initPasswordToggles();
  initSignupValidation();
  initDonationFormValidation();
  initAdminScheduleForm();
  initScheduledDrivePicker();
});

function initPasswordToggles() {
  document.querySelectorAll("[data-toggle-password]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const targetId = btn.getAttribute("data-toggle-password");
      const input = document.getElementById(targetId);
      const icon = btn.querySelector("i");
      if (!input) return;

      const isPassword = input.type === "password";
      input.type = isPassword ? "text" : "password";
      if (icon) {
        icon.classList.toggle("bi-eye", !isPassword);
        icon.classList.toggle("bi-eye-slash", isPassword);
      }
      btn.setAttribute("aria-label", isPassword ? "Hide password" : "Show password");
    });
  });
}

function initSignupValidation() {
  const signupForm = document.getElementById("signupForm");
  if (!signupForm) return;

  const passwordInput = document.getElementById("password");
  const confirmInput = document.getElementById("confirm_password");
  const matchFeedback = document.getElementById("confirmPasswordFeedback");

  const checkMatch = () => {
    if (!passwordInput || !confirmInput || !matchFeedback) return true;
    if (!confirmInput.value) {
      confirmInput.classList.remove("is-invalid", "is-valid");
      return true;
    }
    const matches = passwordInput.value === confirmInput.value;
    confirmInput.classList.toggle("is-invalid", !matches);
    confirmInput.classList.toggle("is-valid", matches);
    matchFeedback.textContent = matches ? "" : "Passwords do not match.";
    return matches;
  };

  if (passwordInput && confirmInput) {
    passwordInput.addEventListener("input", checkMatch);
    confirmInput.addEventListener("input", checkMatch);
  }

  signupForm.addEventListener("submit", (event) => {
    const email = document.getElementById("email");
    const fullName = document.getElementById("full_name");
    let valid = true;

    if (fullName && fullName.value.trim().length < 2) {
      setFieldError(fullName, "Please enter your full name (at least 2 characters).");
      valid = false;
    } else if (fullName) {
      clearFieldError(fullName);
    }

    if (email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.value.trim())) {
      setFieldError(email, "Please enter a valid Gmail or email address.");
      valid = false;
    } else if (email) {
      clearFieldError(email);
    }

    if (passwordInput) {
      const pw = passwordInput.value;
      if (pw.length < 8 || !/[A-Za-z]/.test(pw) || !/\d/.test(pw)) {
        setFieldError(
          passwordInput,
          "Password must be at least 8 characters and include a letter and a number."
        );
        valid = false;
      } else {
        clearFieldError(passwordInput);
      }
    }

    if (!checkMatch()) {
      valid = false;
    }

    if (!valid) {
      event.preventDefault();
    }
  });
}

function initDonationFormValidation() {
  const form = document.getElementById("donationForm");
  if (!form) return;

  const isEditMode = form.getAttribute("data-edit-mode") === "true";
  const isFixedSchedule = form.getAttribute("data-fixed-schedule") === "true";
  const medicalDetailsGroup = document.getElementById("medicalDetailsGroup");
  const medicalDetailsInput = document.getElementById("medical_details");
  const medicalRadios = form.querySelectorAll('input[name="medical_issues"]');
  const phoneInput = document.getElementById("phone_number");
  const aadharInput = document.getElementById("aadhar_number");
  const certInput = document.getElementById("medical_certificate");
  const submitBtn = document.getElementById("submitDonationBtn");

  // Enforce numeric-only typing for phone and aadhar
  [phoneInput, aadharInput].forEach((input) => {
    if (!input) return;
    input.addEventListener("input", () => {
      input.value = input.value.replace(/\D/g, "");
    });
  });

  const toggleMedicalDetails = () => {
    const selected = form.querySelector('input[name="medical_issues"]:checked');
    const hasIssues = selected && selected.value === "Yes";
    if (medicalDetailsGroup) {
      medicalDetailsGroup.classList.toggle("d-none", !hasIssues);
    }
    if (medicalDetailsInput) {
      medicalDetailsInput.required = hasIssues;
      if (!hasIssues) {
        clearFieldError(medicalDetailsInput);
      }
    }
  };

  medicalRadios.forEach((radio) => {
    radio.addEventListener("change", toggleMedicalDetails);
  });
  toggleMedicalDetails();

  form.addEventListener("submit", (event) => {
    let valid = true;

    const donationDate = document.getElementById("donation_date");
    const donationTime = document.getElementById("donation_time");
    const donationVenue = document.getElementById("donation_venue");
    const fullName = document.getElementById("full_name");
    const bloodGroup = document.getElementById("blood_group");
    const age = document.getElementById("age");
    const weight = document.getElementById("weight");
    const height = document.getElementById("height");
    const disclaimer = document.getElementById("medical_disclaimer");

    if (!isFixedSchedule) {
      // Date check
      if (donationDate) {
        const todayStr = new Date().toISOString().split("T")[0];
        if (!donationDate.value || donationDate.value < todayStr) {
          setFieldError(donationDate, "Please select today or a future donation date.");
          valid = false;
        } else {
          clearFieldError(donationDate);
        }
      }

      // Time check (08:00 - 18:00)
      if (donationTime) {
        const val = donationTime.value;
        if (!val || val < "08:00" || val > "18:00") {
          setFieldError(donationTime, "Please choose a time between 08:00 and 18:00.");
          valid = false;
        } else {
          clearFieldError(donationTime);
        }
      }

      // Venue check
      if (donationVenue) {
        if (!donationVenue.value.trim()) {
          setFieldError(donationVenue, "Please select a blood donation venue.");
          valid = false;
        } else {
          clearFieldError(donationVenue);
        }
      }
    }

    // Full Name
    if (fullName) {
      if (fullName.value.trim().length < 2) {
        setFieldError(fullName, "Please enter your full name (at least 2 characters).");
        valid = false;
      } else {
        clearFieldError(fullName);
      }
    }

    // Phone Number (exactly 10 digits)
    if (phoneInput) {
      if (!/^\d{10}$/.test(phoneInput.value.trim())) {
        setFieldError(phoneInput, "Phone number must be exactly 10 digits.");
        valid = false;
      } else {
        clearFieldError(phoneInput);
      }
    }

    // Blood Group
    if (bloodGroup) {
      if (!bloodGroup.value.trim()) {
        setFieldError(bloodGroup, "Please select your blood group.");
        valid = false;
      } else {
        clearFieldError(bloodGroup);
      }
    }

    // Age (18 - 65)
    if (age) {
      const ageVal = Number(age.value);
      if (!Number.isInteger(ageVal) || ageVal < 18 || ageVal > 65) {
        setFieldError(age, "Donor age must be between 18 and 65 years.");
        valid = false;
      } else {
        clearFieldError(age);
      }
    }

    // Weight (45 - 250 kg)
    if (weight) {
      const wVal = parseFloat(weight.value);
      if (Number.isNaN(wVal) || wVal < 45 || wVal > 250) {
        setFieldError(weight, "Donor weight must be between 45 kg and 250 kg.");
        valid = false;
      } else {
        clearFieldError(weight);
      }
    }

    // Height (100 - 250 cm)
    if (height) {
      const hVal = parseFloat(height.value);
      if (Number.isNaN(hVal) || hVal < 100 || hVal > 250) {
        setFieldError(height, "Donor height must be between 100 cm and 250 cm.");
        valid = false;
      } else {
        clearFieldError(height);
      }
    }

    // Aadhar Number (exactly 12 digits, required on new registration)
    if (!isEditMode && aadharInput) {
      if (!/^\d{12}$/.test(aadharInput.value.trim())) {
        setFieldError(aadharInput, "Aadhar number must be exactly 12 digits.");
        valid = false;
      } else {
        clearFieldError(aadharInput);
      }
    }

    // Medical details required when Yes
    const selectedIssue = form.querySelector('input[name="medical_issues"]:checked');
    if (selectedIssue && selectedIssue.value === "Yes" && medicalDetailsInput) {
      if (medicalDetailsInput.value.trim().length < 5) {
        setFieldError(
          medicalDetailsInput,
          "Please describe your medical issue (at least 5 characters)."
        );
        valid = false;
      } else {
        clearFieldError(medicalDetailsInput);
      }
    }

    // Certificate file validation
    if (certInput && certInput.files && certInput.files.length > 0) {
      const file = certInput.files[0];
      const allowedExt = ["pdf", "jpg", "jpeg", "png"];
      const ext = file.name.includes(".") ? file.name.split(".").pop().toLowerCase() : "";
      if (!allowedExt.includes(ext)) {
        setFieldError(certInput, "Only PDF, JPG, JPEG, or PNG files are allowed.");
        valid = false;
      } else if (file.size > 5 * 1024 * 1024) {
        setFieldError(certInput, "File size must not exceed 5 MB.");
        valid = false;
      } else {
        clearFieldError(certInput);
      }
    }

    // Disclaimer check
    if (!isEditMode && disclaimer) {
      if (!disclaimer.checked) {
        setFieldError(
          disclaimer,
          "Please confirm that you have read the medical eligibility disclaimer."
        );
        valid = false;
      } else {
        clearFieldError(disclaimer);
      }
    }

    if (!valid) {
      event.preventDefault();
      const firstInvalid = form.querySelector(".is-invalid");
      if (firstInvalid) {
        firstInvalid.scrollIntoView({ behavior: "smooth", block: "center" });
      }
      return;
    }

    // Prevent duplicate submission from double clicks
    if (submitBtn) {
      submitBtn.disabled = true;
      submitBtn.innerHTML =
        '<span class="spinner-border spinner-border-sm me-2" role="status" aria-hidden="true"></span>Submitting...';
    }
  });
}

function setFieldError(element, message) {
  element.classList.add("is-invalid");
  element.classList.remove("is-valid");
  const container = element.closest(".mb-3, .col-md-6, .col-md-4, .col-md-3, .col-12") || element.parentElement;
  if (!container) return;
  const feedback = container.querySelector(".invalid-feedback");
  if (feedback) {
    feedback.textContent = message;
  }
}

function clearFieldError(element) {
  element.classList.remove("is-invalid");
  const container = element.closest(".mb-3, .col-md-6, .col-md-4, .col-md-3, .col-12") || element.parentElement;
  if (!container) return;
  const feedback = container.querySelector(".invalid-feedback");
  if (feedback && feedback.getAttribute("data-server-error") !== "true") {
    feedback.textContent = "";
  }
}

function initAdminScheduleForm() {
  const form = document.getElementById("adminScheduleForm");
  if (!form) return;

  const monthInput = document.getElementById("drive_month");
  const dateInput = document.getElementById("drive_date");
  const venueSelect = document.getElementById("venue_choice");
  const customVenueInput = document.getElementById("custom_venue");

  if (monthInput && dateInput) {
    const syncDateBounds = () => {
      if (!monthInput.value) return;
      const [year, month] = monthInput.value.split("-").map(Number);
      const lastDay = new Date(year, month, 0).getDate();
      const monthMin = `${monthInput.value}-01`;
      const todayStr = new Date().toISOString().split("T")[0];
      dateInput.min = monthMin > todayStr ? monthMin : todayStr;
      dateInput.max = `${monthInput.value}-${String(lastDay).padStart(2, "0")}`;
      if (dateInput.value && !dateInput.value.startsWith(monthInput.value)) {
        dateInput.value = "";
      }
    };
    monthInput.addEventListener("change", syncDateBounds);
    dateInput.addEventListener("change", () => {
      if (dateInput.value) {
        monthInput.value = dateInput.value.slice(0, 7);
      }
    });
    syncDateBounds();
  }

  if (venueSelect && customVenueInput) {
    const toggleCustom = () => {
      const isCustom = venueSelect.value === "__custom__";
      customVenueInput.classList.toggle("d-none", !isCustom);
      customVenueInput.required = isCustom;
    };
    venueSelect.addEventListener("change", toggleCustom);
    toggleCustom();
  }
}

function initScheduledDrivePicker() {
  const box = document.getElementById("scheduledDriveBox");
  if (!box) return;

  const monthFilter = document.getElementById("drive_month_filter");
  const driveSelect = document.getElementById("scheduled_drive_select");
  const dateInput = document.getElementById("donation_date");
  const venueSelect = document.getElementById("donation_venue");
  const timeInput = document.getElementById("donation_time");

  if (monthFilter && driveSelect) {
    monthFilter.addEventListener("change", () => {
      const selectedMonth = monthFilter.value;
      Array.from(driveSelect.options).forEach((opt) => {
        if (!opt.value) return;
        const optMonth = opt.getAttribute("data-month") || "";
        opt.hidden = Boolean(selectedMonth && optMonth !== selectedMonth);
      });
      if (driveSelect.selectedOptions[0] && driveSelect.selectedOptions[0].hidden) {
        driveSelect.value = "";
      }
    });
  }

  if (driveSelect && dateInput && venueSelect) {
    driveSelect.addEventListener("change", () => {
      if (!driveSelect.value) return;
      const [pickedDate, pickedVenue] = driveSelect.value.split("||");
      const opt = driveSelect.selectedOptions[0];
      dateInput.value = pickedDate;
      venueSelect.value = pickedVenue;
      if (timeInput && opt) {
        const startT = opt.getAttribute("data-start");
        const endT = opt.getAttribute("data-end");
        if (startT) timeInput.min = startT;
        if (endT) timeInput.max = endT;
      }
    });
  }
}
