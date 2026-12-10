import Modal from './Modal.jsx'
import TabLoading from './TabLoading.jsx'

export default function modalLoading({ icon, title, subtitle, cls, onClose }) {
  return (
    <Modal loading icon={icon} title={title} subtitle={subtitle} cls={cls} onClose={onClose}>
      <TabLoading />
    </Modal>
  )
}
