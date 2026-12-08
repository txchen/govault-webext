export {
  classifyLoginInput,
  detectLoginFields,
  detectLoginFieldsForInput,
  isVisibleEditableInput,
  type DetectedLoginFields,
  type LoginInputClassification,
} from "./detect";
export {
  applyCardFill,
  applyIdentityFill,
  applyLoginFill,
  setInputValue,
  type CardFillData,
  type FillResult,
  type IdentityFillData,
  type LoginCredentials,
  type StructuredFillResult,
} from "./fill";
export {
  createInlineAutofillController,
  type InlineAutofillController,
  type InlineAutofillTransport,
  type InlineFillItemResult,
  type InlineListMatchesResult,
} from "./inline-controller";
export {
  computeMenuPosition,
  computeTriggerPosition,
  type MenuPosition,
  type TriggerPosition,
} from "./position";
export {
  createSavePromptController,
  type CaptureLoginResult,
  type ConfirmSaveResult,
  type DismissSaveResult,
  type SavePromptController,
  type SavePromptTransport,
} from "./save-prompt";
export {
  createSaveToastView,
  type SaveToastCallbacks,
  type SaveToastView,
} from "./save-toast";
