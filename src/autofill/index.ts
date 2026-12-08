export {
  classifyLoginInput,
  detectLoginFields,
  detectLoginFieldsForInput,
  isVisibleEditableInput,
  type DetectedLoginFields,
  type LoginInputClassification,
} from "./detect";
export { applyLoginFill, setInputValue, type FillResult, type LoginCredentials } from "./fill";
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
